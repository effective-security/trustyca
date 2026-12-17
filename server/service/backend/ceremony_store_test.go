package backend

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/xdb"
	"github.com/lib/pq"
	"go.uber.org/mock/gomock"
)

// testApprovers is the number of members that can approve at every scope
// of the tests, as the mock DB counts them
const testApprovers = 3

// uniqueViolationCode is the PostgreSQL code of a unique violation
const uniqueViolationCode = "23505"

// policyKey is the scope of a policy: the org and the project
type policyKey struct {
	orgID     uint64
	projectID uint64
}

// ceremonyStore holds the approval policies and the ceremonies the mock DB
// serves, and moves a ceremony as the DB does: a decision is counted once
// a person, a move asks for the status, the time and the lease. The tests
// of internal/db/pgsql cover the SQL itself.
type ceremonyStore struct {
	txMu      sync.Mutex
	mu        sync.Mutex
	nextID    uint64
	policies  map[policyKey]*model.CaPolicy
	rows      map[uint64]*model.Ceremony
	approvals model.CeremonyApprovalSlice
	approvers uint32
}

func newCeremonyStore() *ceremonyStore {
	return &ceremonyStore{
		nextID:    9000,
		policies:  map[policyKey]*model.CaPolicy{},
		rows:      map[uint64]*model.Ceremony{},
		approvers: testApprovers,
	}
}

// expect serves the policies and the ceremonies of the store from the mock
// DB
func (s *ceremonyStore) expect(cadb *mocktrustycadb.MockCaDb, orgsdb *mocktrustycadb.MockOrgsDb) {
	cadb.EXPECT().WithAuthorityTx(gomock.Any(), gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(func(_ context.Context, _ uint64, _ bool, run func(db.AuthorityTx) error) error {
		s.txMu.Lock()
		defer s.txMu.Unlock()
		return run(cadb)
	}).AnyTimes()
	cadb.EXPECT().GetPolicy(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(s.getPolicy).AnyTimes()
	cadb.EXPECT().SetPolicy(gomock.Any(), gomock.Any()).DoAndReturn(s.setPolicy).AnyTimes()
	cadb.EXPECT().RegisterCeremony(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(s.register).AnyTimes()
	cadb.EXPECT().GetCeremony(gomock.Any(), gomock.Any()).DoAndReturn(s.get).AnyTimes()
	cadb.EXPECT().GetCeremonyApprovals(gomock.Any(), gomock.Any()).DoAndReturn(s.getApprovals).AnyTimes()
	cadb.EXPECT().ListCeremonies(gomock.Any(), gomock.Any()).DoAndReturn(s.list).AnyTimes()
	cadb.EXPECT().DecideCeremony(gomock.Any(), gomock.Any()).DoAndReturn(s.decide).AnyTimes()
	cadb.EXPECT().UpdateCeremonyStatus(gomock.Any(), gomock.Any()).DoAndReturn(s.updateStatus).AnyTimes()
	cadb.EXPECT().ClaimCeremony(gomock.Any(), gomock.Any()).DoAndReturn(s.claim).AnyTimes()
	cadb.EXPECT().CompleteCeremony(gomock.Any(), gomock.Any()).DoAndReturn(s.complete).AnyTimes()
	orgsdb.EXPECT().CountMembers(gomock.Any(), gomock.Any()).DoAndReturn(s.countMembers).AnyTimes()
}

func (s *ceremonyStore) id() xdb.ID {
	s.nextID++
	return xdb.NewID(s.nextID)
}

// policy sets the policy of a scope, outside the service
func (s *ceremonyStore) policy(orgID, projectID xdb.ID, approvals uint32) {
	m := &model.CaPolicy{
		OrgID:     ownID(orgID),
		ProjectID: ownID(projectID),
		Approvals: approvals,
	}
	m.SetTTL(model.DefaultCeremonyTTL)
	_, err := s.setPolicy(context.Background(), m)
	if err != nil {
		panic(err)
	}
}

// change applies a change to a stored ceremony, outside the service
func (s *ceremonyStore) change(id string, mod func(m *model.Ceremony)) {
	s.mu.Lock()
	defer s.mu.Unlock()
	cid, err := xdb.ParseID(id)
	if err != nil {
		panic(err)
	}
	mod(s.rows[cid.UInt64()])
}

// expire moves the time a ceremony waits until into the past
func (s *ceremonyStore) expire(id string) {
	s.change(id, func(m *model.Ceremony) {
		m.ExpiresAt = xdb.UTC(time.Now().Add(-time.Minute))
	})
}

// row returns a copy of a stored ceremony
func (s *ceremonyStore) row(id string) *model.Ceremony {
	var res model.Ceremony
	s.change(id, func(m *model.Ceremony) { res = *m })
	return &res
}

func (s *ceremonyStore) countMembers(_ context.Context, req *query.CountMembersRequest) (uint32, error) {
	err := req.Validate()
	if err != nil {
		return 0, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.approvers, nil
}

func (s *ceremonyStore) getPolicy(_ context.Context, orgID, projectID uint64) (*model.CaPolicy, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	for _, key := range []policyKey{{orgID, projectID}, {orgID, 0}} {
		if m, ok := s.policies[key]; ok {
			res := *m
			return &res, nil
		}
	}
	return nil, notFoundErr("ca_policy", orgID)
}

func (s *ceremonyStore) setPolicy(_ context.Context, m *model.CaPolicy) (*model.CaPolicy, error) {
	err := m.Validate()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	row := *m
	key := policyKey{row.OrgID.UInt64(), row.ProjectID.UInt64()}
	row.UpdatedAt = xdb.UTC(time.Now())
	row.CreatedAt = row.UpdatedAt
	if cur, ok := s.policies[key]; ok {
		row.ID = cur.ID
		row.CreatedAt = cur.CreatedAt
	} else {
		row.ID = s.id()
	}
	s.policies[key] = &row
	res := row
	return &res, nil
}

func (s *ceremonyStore) register(_ context.Context, m *model.Ceremony, approval *model.CeremonyApproval) (*model.Ceremony, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	row := *m
	row.ID = s.id()
	row.OrgID = ownID(row.OrgID)
	row.ProjectID = ownID(row.ProjectID)
	row.RequestedBy = ownID(row.RequestedBy)
	err := row.Validate()
	if err != nil {
		return nil, err
	}
	row.CreatedAt = xdb.UTC(time.Now())
	row.UpdatedAt = row.CreatedAt
	first := *approval
	first.ID = s.id()
	first.CeremonyID = row.ID
	first.OrgID = row.OrgID
	first.Digest = row.Digest
	first.CreatedAt = row.CreatedAt
	err = first.Validate()
	if err != nil {
		return nil, err
	}
	s.rows[row.ID.UInt64()] = &row
	s.approvals = append(s.approvals, &first)
	res := row
	return &res, nil
}

func (s *ceremonyStore) get(_ context.Context, id uint64) (*model.Ceremony, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	if m, ok := s.rows[id]; ok {
		res := *m
		return &res, nil
	}
	return nil, notFoundErr("ceremony", id)
}

func (s *ceremonyStore) getApprovals(_ context.Context, req *query.GetCeremonyApprovalsRequest) (model.CeremonyApprovalSlice, error) {
	err := req.Validate()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	var res model.CeremonyApprovalSlice
	for _, a := range s.approvals {
		if (req.AllOrgs || a.OrgID.UInt64() == req.OrgID) && slices.Contains(req.CeremonyIDs, a.CeremonyID.UInt64()) {
			row := *a
			res = append(res, &row)
		}
	}
	return res, nil
}

// list serves the org, the project, the visible projects, the status at
// this time, the type and the limit of the request, newest first
func (s *ceremonyStore) list(_ context.Context, req *query.ListCeremoniesRequest) (*model.CeremonyResult, error) {
	err := req.Validate()
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	var res model.CeremonyResult
	for _, m := range s.rows {
		switch {
		case !req.AllOrgs && m.OrgID.UInt64() != req.OrgID:
		case req.ProjectID != 0 && m.ProjectID.UInt64() != req.ProjectID:
		case req.ProjectID == 0 && req.ProjectIDs != nil && !m.ProjectID.IsZero() && !slices.Contains(req.ProjectIDs, m.ProjectID.UInt64()):
		case req.Status != pb.CeremonyStatus_Unknown && m.StatusAt(now) != req.Status:
		case req.Type != pb.CeremonyType_Unknown && m.Type != req.Type:
		default:
			row := *m
			res.Rows = append(res.Rows, &row)
		}
	}
	slices.SortFunc(res.Rows, func(a, b *model.Ceremony) int {
		return int(b.ID.UInt64()) - int(a.ID.UInt64())
	})
	if req.Limit > 0 && uint32(len(res.Rows)) > req.Limit {
		res.Rows = res.Rows[:req.Limit]
	}
	return &res, nil
}

// waits reports a ceremony of the org in one of the statuses that has not
// expired
func waits(m *model.Ceremony, orgID uint64, from []pb.CeremonyStatus_Enum, now time.Time) bool {
	return m != nil &&
		m.OrgID.UInt64() == orgID &&
		slices.Contains(from, m.Status) &&
		now.Before(m.ExpiresAt.UTC())
}

// locked reports a ceremony an execution holds
func locked(m *model.Ceremony, now time.Time) bool {
	return !m.LockedUntil.IsZero() && now.Before(m.LockedUntil.UTC())
}

func (s *ceremonyStore) decide(_ context.Context, a *model.CeremonyApproval) (*model.Ceremony, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	m := s.rows[a.CeremonyID.UInt64()]
	if !waits(m, a.OrgID.UInt64(), []pb.CeremonyStatus_Enum{pb.CeremonyStatus_Pending}, now) || m.Digest != a.Digest {
		return nil, errors.WithStack(db.ErrCeremonyState)
	}
	row := *a
	row.ID = s.id()
	row.CreatedAt = xdb.UTC(now)
	err := row.Validate()
	if err != nil {
		return nil, err
	}
	var approved uint32
	for _, cur := range s.approvals {
		if cur.CeremonyID.UInt64() != m.ID.UInt64() {
			continue
		}
		if cur.Principal == row.Principal {
			return nil, errors.WithStack(&pq.Error{
				Code:       uniqueViolationCode,
				Constraint: db.UniqueCeremonyApproval,
			})
		}
		if cur.Decision == pb.ApprovalDecision_Approved {
			approved++
		}
	}
	s.approvals = append(s.approvals, &row)
	switch {
	case row.Decision == pb.ApprovalDecision_Rejected:
		m.Status = pb.CeremonyStatus_Rejected
	case approved+1 >= m.Required:
		m.Status = pb.CeremonyStatus_Approved
	}
	m.UpdatedAt = xdb.UTC(now)
	res := *m
	return &res, nil
}

func (s *ceremonyStore) updateStatus(_ context.Context, req *query.UpdateCeremonyStatusRequest) (*model.Ceremony, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	m := s.rows[req.ID]
	if !waits(m, req.OrgID, req.From, now) || locked(m, now) {
		return nil, errors.WithStack(db.ErrCeremonyState)
	}
	m.Status = req.Status
	m.UpdatedAt = xdb.UTC(now)
	res := *m
	return &res, nil
}

func (s *ceremonyStore) claim(_ context.Context, req *query.ClaimCeremonyRequest) (*model.Ceremony, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	m := s.rows[req.ID]
	if !waits(m, req.OrgID, req.From, now) || locked(m, now) {
		return nil, errors.WithStack(db.ErrCeremonyState)
	}
	m.LockedUntil = xdb.UTC(now.Add(req.Lease))
	m.UpdatedAt = xdb.UTC(now)
	res := *m
	return &res, nil
}

func (s *ceremonyStore) complete(_ context.Context, req *query.CompleteCeremonyRequest) (*model.Ceremony, error) {
	s.mu.Lock()
	defer s.mu.Unlock()
	now := time.Now()
	m := s.rows[req.ID]
	if m == nil || m.OrgID.UInt64() != req.OrgID {
		return nil, errors.WithStack(db.ErrCeremonyState)
	}
	if req.LockedUntil.IsZero() || m.Status == pb.CeremonyStatus_Executed || !m.LockedUntil.UTC().Equal(req.LockedUntil.UTC()) {
		return nil, errors.WithStack(db.ErrCeremonyState)
	}
	m.Status = req.Status
	m.RefID = xdb.NewID(req.RefID)
	m.Error = req.Error
	m.ExecutedBy = req.ExecutedBy
	m.ExecutedAt = xdb.UTC(now)
	m.LockedUntil = xdb.Time{}
	m.UpdatedAt = xdb.UTC(now)
	res := *m
	return &res, nil
}
