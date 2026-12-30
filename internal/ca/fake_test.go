package ca_test

import (
	"cmp"
	"context"
	"database/sql"
	"encoding/json"
	"fmt"
	"slices"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
)

// fakeDb is a map-backed CaDb for the issuer, root and profile rows the
// registry uses; the methods it does not implement panic
// through the nil embedded interface. It counts the calls per method and
// can fail every query with Err.
type fakeDb struct {
	db.CaDb

	mu       sync.Mutex
	nextID   uint64
	issuers  map[uint64]*model.Issuer
	profiles map[uint64]*model.CertificateProfile
	roots    map[string]*model.RootCertificate
	revoked  map[uint64]*model.Revoked
	crls     map[string]*model.Crl
	calls    map[string]int
	// reports are the numbers of the CRLs the issuers were reported for,
	// and events the events of the reports
	reports map[uint64]int64
	events  []*model.Event
	// reported are the numbers of the CRLs that were reported to the end, by
	// key identifier
	reported map[string]int64
	// eventErrOrg fails the reports to the org when set
	eventErrOrg uint64
	// Err fails every query when set
	Err error
	// ErrOn fails the queries of the named method when set
	ErrOn string
	// Stale is the number of upcoming PublishCrl calls that behave as if
	// another publisher stored a CRL of the issuer first: the issuer
	// number is bumped and db.ErrStaleCrlNumber returned
	Stale int
}

func newFakeDb() *fakeDb {
	return &fakeDb{
		nextID:   1000,
		issuers:  map[uint64]*model.Issuer{},
		profiles: map[uint64]*model.CertificateProfile{},
		roots:    map[string]*model.RootCertificate{},
		revoked:  map[uint64]*model.Revoked{},
		crls:     map[string]*model.Crl{},
		calls:    map[string]int{},
		reports:  map[uint64]int64{},
		reported: map[string]int64{},
	}
}

func notFound(table string, id any) error {
	return xdb.CheckNotFoundError(sql.ErrNoRows, table, id)
}

// enter counts the call and returns the configured failure
func (f *fakeDb) enter(name string) error {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls[name]++
	if f.Err == nil && f.ErrOn == name {
		return errors.Errorf("%s failed", name)
	}
	return f.Err
}

// Calls returns the number of calls of the method
func (f *fakeDb) Calls(name string) int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return f.calls[name]
}

// ResetCalls clears the call counters
func (f *fakeDb) ResetCalls() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.calls = map[string]int{}
}

func (f *fakeDb) id() xdb.ID {
	f.nextID++
	return xdb.NewID(f.nextID)
}

func sameScope(orgID, projectID xdb.ID, org, project uint64) bool {
	return orgID.UInt64() == org && projectID.UInt64() == project
}

func (f *fakeDb) GetIssuer(_ context.Context, id uint64) (*model.Issuer, error) {
	if err := f.enter("GetIssuer"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if m, ok := f.issuers[id]; ok {
		res := *m
		return &res, nil
	}
	return nil, notFound("issuer", id)
}

func (f *fakeDb) FindIssuer(_ context.Context, orgID, projectID uint64, label string) (*model.Issuer, error) {
	if err := f.enter("FindIssuer"); err != nil {
		return nil, err
	}
	if err := query.CheckOrg(orgID); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	// the Active issuer, else the Pending one, else the newest, as the DB
	var found *model.Issuer
	for _, m := range f.issuers {
		if sameScope(m.OrgID, m.ProjectID, orgID, projectID) && m.Label == label &&
			(found == nil || cmp.Or(
				cmp.Compare(labelRank(m), labelRank(found)),
				cmp.Compare(m.ID.UInt64(), found.ID.UInt64())) > 0) {
			found = m
		}
	}
	if found == nil {
		return nil, notFound("issuer", fmt.Sprintf("%d/%d/%s", orgID, projectID, label))
	}
	res := *found
	return &res, nil
}

// uniqueIssuerLabel is the unique index of the labels of the issuers
const uniqueIssuerLabel = "unique_issuer_org_project_label"

// labelUnique reports whether an issuer with the status holds its label in
// its scope, as the partial unique index of the DB has it, which includes
// the status: a scope has one Pending, one Active and one External issuer
// with a label, and any number of Archived and Destroyed ones, the issuers
// that the label was renewed from
func labelUnique(status pb.IssuerStatus_Enum) bool {
	switch status {
	case pb.IssuerStatus_Pending, pb.IssuerStatus_Active, pb.IssuerStatus_External:
		return true
	}
	return false
}

// labelTaken reports whether another issuer of the scope of m holds its
// label with the status that m is about to get; the caller holds the lock
func (f *fakeDb) labelTaken(m *model.Issuer, status pb.IssuerStatus_Enum) bool {
	if !labelUnique(status) {
		return false
	}
	for _, r := range f.issuers {
		if r.ID.UInt64() != m.ID.UInt64() &&
			sameScope(r.OrgID, r.ProjectID, m.OrgID.UInt64(), m.ProjectID.UInt64()) &&
			r.Label == m.Label &&
			r.Status == status {
			return true
		}
	}
	return false
}

// labelRank orders the issuers that share a label
func labelRank(m *model.Issuer) int {
	switch m.Status {
	case pb.IssuerStatus_Active:
		return 2
	case pb.IssuerStatus_Pending:
		return 1
	}
	return 0
}

func (f *fakeDb) GetIssuerBySKID(_ context.Context, skid string) (*model.Issuer, error) {
	if err := f.enter("GetIssuerBySKID"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range f.issuers {
		if m.Skid == skid {
			res := *m
			return &res, nil
		}
	}
	return nil, notFound("issuer", skid)
}

// RegisterIssuer stores the issuer and its anchor, both or neither, as the
// transaction of the DB does; a root requires its anchor, any other issuer
// takes none
func (f *fakeDb) RegisterIssuer(_ context.Context, m *model.Issuer, anchor *model.RootCertificate) (*model.Issuer, error) {
	if err := f.enter("RegisterIssuer"); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	if (m.Type == pb.AuthorityType_Root) != (anchor != nil) {
		return nil, errors.Errorf("a %s issuer with anchor %t", m.Type.String(), anchor != nil)
	}
	if anchor != nil {
		if err := anchor.Validate(); err != nil {
			return nil, err
		}
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.labelTaken(m, m.Status) {
		return nil, uniqueViolation(uniqueIssuerLabel)
	}
	for _, r := range f.issuers {
		if m.Skid != "" && r.Skid == m.Skid {
			return nil, uniqueViolation("unique_issuer_skid")
		}
	}
	if anchor != nil {
		if cur, ok := f.roots[anchor.Sha256]; ok && cur.OrgID.UInt64() != anchor.OrgID.UInt64() {
			return nil, errors.WithStack(db.ErrRootConflict)
		}
	}
	res := *m
	res.ID = f.id()
	res.CreatedAt = xdb.UTC(time.Now())
	res.UpdatedAt = res.CreatedAt
	f.issuers[res.ID.UInt64()] = &res
	if anchor != nil {
		f.upsertRoot(anchor)
	}
	out := res
	return &out, nil
}

func (f *fakeDb) UpdateIssuer(_ context.Context, req *query.UpdateIssuerRequest) (*model.Issuer, error) {
	if err := f.enter("UpdateIssuer"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	m, ok := f.issuers[req.ID]
	if !ok || m.OrgID.UInt64() != req.OrgID ||
		req.FromStatus != pb.IssuerStatus_Unknown && m.Status != req.FromStatus {
		return nil, notFound("issuer", req.ID)
	}
	if req.Status != pb.IssuerStatus_Unknown {
		if f.labelTaken(m, req.Status) {
			return nil, uniqueViolation(uniqueIssuerLabel)
		}
		m.Status = req.Status
		if req.Status == pb.IssuerStatus_Destroyed {
			m.KeyProtected = ""
		}
	}
	if len(req.Config) > 0 {
		m.Config = model.JSON(req.Config)
	}
	// the DB clock has millisecond precision; make the update observable
	m.UpdatedAt = xdb.UTC(m.UpdatedAt.UTC().Add(time.Millisecond))
	res := *m
	return &res, nil
}

func (f *fakeDb) ActivateIssuer(_ context.Context, m *model.Issuer) (*model.Issuer, error) {
	if err := f.enter("ActivateIssuer"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	cur, ok := f.issuers[m.ID.UInt64()]
	if !ok || cur.Status != pb.IssuerStatus_Pending || cur.OrgID.UInt64() != m.OrgID.UInt64() {
		return nil, notFound("issuer", m.ID.UInt64())
	}
	res := *m
	if f.labelTaken(&res, pb.IssuerStatus_Active) {
		return nil, uniqueViolation(uniqueIssuerLabel)
	}
	res.Status = pb.IssuerStatus_Active
	res.CsrPem = ""
	res.UpdatedAt = xdb.UTC(cur.UpdatedAt.UTC().Add(time.Millisecond))
	f.issuers[res.ID.UInt64()] = &res
	out := res
	return &out, nil
}

func (f *fakeDb) RegisterRoot(_ context.Context, m *model.RootCertificate) (*model.RootCertificate, error) {
	if err := f.enter("RegisterRoot"); err != nil {
		return nil, err
	}
	if err := m.Validate(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if cur, ok := f.roots[m.Sha256]; ok && cur.OrgID.UInt64() != m.OrgID.UInt64() {
		return nil, errors.WithStack(db.ErrRootConflict)
	}
	return f.upsertRoot(m), nil
}

// upsertRoot stores the anchor, or updates the trust of the anchor of the
// same scope; the caller holds the lock and checked the scope
func (f *fakeDb) upsertRoot(m *model.RootCertificate) *model.RootCertificate {
	if cur, ok := f.roots[m.Sha256]; ok {
		cur.Trust = m.Trust
		res := *cur
		return &res
	}
	res := *m
	res.ID = f.id()
	res.CreatedAt = xdb.UTC(time.Now())
	f.roots[res.Sha256] = &res
	out := res
	return &out
}

func (f *fakeDb) GetProfile(_ context.Context, id uint64) (*model.CertificateProfile, error) {
	if err := f.enter("GetProfile"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if m, ok := f.profiles[id]; ok {
		res := *m
		return &res, nil
	}
	return nil, notFound("certificate_profile", id)
}

func (f *fakeDb) FindProfile(_ context.Context, orgID, projectID uint64, label string) (*model.CertificateProfile, error) {
	if err := f.enter("FindProfile"); err != nil {
		return nil, err
	}
	if err := query.CheckOrg(orgID); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, m := range f.profiles {
		if sameScope(m.OrgID, m.ProjectID, orgID, projectID) && m.Label == label {
			res := *m
			return &res, nil
		}
	}
	return nil, notFound("certificate_profile", fmt.Sprintf("%d/%d/%s", orgID, projectID, label))
}

func (f *fakeDb) RegisterProfile(_ context.Context, m *model.CertificateProfile) (*model.CertificateProfile, error) {
	if err := f.enter("RegisterProfile"); err != nil {
		return nil, err
	}
	im := *m
	if im.Status == pb.ItemStatus_Unknown {
		im.Status = pb.ItemStatus_Active
	}
	if err := im.Validate(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	for _, cur := range f.profiles {
		if sameScope(cur.OrgID, cur.ProjectID, im.OrgID.UInt64(), im.ProjectID.UInt64()) && cur.Label == im.Label {
			cur.IssuerLabel = im.IssuerLabel
			cur.Status = im.Status
			cur.Config = im.Config
			// at least a millisecond later, as the DB sets it
			cur.UpdatedAt = xdb.UTC(cur.UpdatedAt.UTC().Add(time.Millisecond))
			res := *cur
			return &res, nil
		}
	}
	im.ID = f.id()
	im.CreatedAt = xdb.UTC(time.Now())
	im.UpdatedAt = im.CreatedAt
	f.profiles[im.ID.UInt64()] = &im
	res := im
	return &res, nil
}

func (f *fakeDb) DeleteProfile(_ context.Context, orgID, id uint64) (int64, error) {
	if err := f.enter("DeleteProfile"); err != nil {
		return 0, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if m, ok := f.profiles[id]; ok && m.OrgID.UInt64() == orgID {
		delete(f.profiles, id)
		return 1, nil
	}
	return 0, nil
}

// rootCount returns the number of trust anchors
func (f *fakeDb) rootCount() int {
	f.mu.Lock()
	defer f.mu.Unlock()
	return len(f.roots)
}

// clearRoots removes every trust anchor, as when a start failed between a
// root issuer and its anchor
func (f *fakeDb) clearRoots() {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.roots = map[string]*model.RootCertificate{}
}

// configJSON returns the stored config of the issuer as a generic document,
// for assertions on the stored settings
func (f *fakeDb) configJSON(id xdb.ID) map[string]any {
	f.mu.Lock()
	defer f.mu.Unlock()
	var res map[string]any
	_ = json.Unmarshal([]byte(f.issuers[id.UInt64()].Config), &res)
	return res
}

// ListIssuers serves the org scope, project, visible projects and status
// of the request, newest first, paged by the cursor
func (f *fakeDb) ListIssuers(_ context.Context, req *query.ListIssuersRequest) (*model.IssuerResult, error) {
	if err := f.enter("ListIssuers"); err != nil {
		return nil, err
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var rows []*model.Issuer
	for _, m := range f.issuers {
		switch {
		case req.OrgID != 0 && m.OrgID.UInt64() != req.OrgID:
		case req.ProjectID != 0 && m.ProjectID.UInt64() != req.ProjectID:
		case req.ProjectID == 0 && req.ProjectIDs != nil && !m.ProjectID.IsZero() && !slices.Contains(req.ProjectIDs, m.ProjectID.UInt64()):
		case req.Status != pb.IssuerStatus_Unknown && m.Status != req.Status:
		default:
			row := *m
			rows = append(rows, &row)
		}
	}
	var res model.IssuerResult
	res.Rows = page(rows, func(m *model.Issuer) uint64 { return m.ID.UInt64() }, req.Limit, req.Cursor, &res.HasNextPage, &res.Cursor)
	return &res, nil
}

// revoke records the revocation of a certificate of the issuer, as
// RevokeCertificate copies it from the certificate row
func (f *fakeDb) revoke(issuer *model.Issuer, serial string, notAfter, revokedAt time.Time, reason pb.ReasonCode_Enum) *model.Revoked {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := &model.Revoked{
		ID:            f.id(),
		OrgID:         issuer.OrgID,
		ProjectID:     issuer.ProjectID,
		CertificateID: f.id(),
		Ikid:          issuer.Skid,
		SerialNumber:  serial,
		NotAfter:      xdb.UTC(notAfter),
		RevokedAt:     xdb.UTC(revokedAt),
		Reason:        reason,
	}
	f.revoked[m.ID.UInt64()] = m
	res := *m
	return &res
}

// ListRevoked serves the org scope, IKID and validity of the request,
// newest first, paged by the cursor
func (f *fakeDb) ListRevoked(_ context.Context, req *query.ListRevokedRequest) (*model.RevokedResult, error) {
	if err := f.enter("ListRevoked"); err != nil {
		return nil, err
	}
	if err := req.Validate(); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var rows []*model.Revoked
	for _, m := range f.revoked {
		switch {
		case req.OrgID != 0 && m.OrgID.UInt64() != req.OrgID:
		case req.IKID != "" && m.Ikid != req.IKID:
		case req.ValidAfter != nil && !m.NotAfter.UTC().After(*req.ValidAfter):
		default:
			row := *m
			rows = append(rows, &row)
		}
	}
	var res model.RevokedResult
	res.Rows = page(rows, func(m *model.Revoked) uint64 { return m.ID.UInt64() }, req.Limit, req.Cursor, &res.HasNextPage, &res.Cursor)
	return &res, nil
}

// page sorts the rows newest first and returns the page of the cursor and
// limit, setting the next cursor when the page is full
func page[T any](rows []*T, id func(*T) uint64, limit uint32, cursor query.Cursor, hasNext *bool, next *string) []*T {
	slices.SortFunc(rows, func(a, b *T) int {
		return cmp.Compare(id(b), id(a))
	})
	if lastID := cursor.LastID(); lastID != 0 {
		rows = slices.DeleteFunc(rows, func(m *T) bool { return id(m) >= lastID })
	}
	if limit != 0 && uint32(len(rows)) > limit {
		rows = rows[:limit]
	}
	if limit != 0 && uint32(len(rows)) == limit {
		*hasNext = true
		*next = query.EncodeCursor(xdb.NewID(id(rows[len(rows)-1])))
	}
	return rows
}

func (f *fakeDb) GetCrl(_ context.Context, ikid string) (*model.Crl, error) {
	if err := f.enter("GetCrl"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if m, ok := f.crls[ikid]; ok {
		res := *m
		return &res, nil
	}
	return nil, notFound("crl", ikid)
}

// PublishCrl stores the CRL and the number on the issuer as the DB does:
// the IKID must be the issuer's SKID and the number greater than the
// issuer's, else nothing is stored
func (f *fakeDb) GetCrls(_ context.Context, ikids []string) ([]*model.Crl, error) {
	if err := f.enter("GetCrls"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var res []*model.Crl
	for _, ikid := range ikids {
		if m, ok := f.crls[ikid]; ok {
			row := *m
			res = append(res, &row)
		}
	}
	return res, nil
}

func (f *fakeDb) PublishCrl(_ context.Context, m *model.Crl) (*model.Crl, error) {
	if err := f.enter("PublishCrl"); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	issuer, ok := f.issuers[m.IssuerID.UInt64()]
	if !ok {
		return nil, notFound("issuer", m.IssuerID.UInt64())
	}
	if issuer.Skid != m.Ikid {
		return nil, errors.Errorf("crl ikid %s does not match issuer %s", m.Ikid, m.IssuerID.String())
	}
	if f.Stale > 0 {
		f.Stale--
		issuer.CrlNumber = m.CrlNumber
		f.crls[m.Ikid] = &model.Crl{
			ID:         f.id(),
			OrgID:      issuer.OrgID,
			ProjectID:  issuer.ProjectID,
			IssuerID:   issuer.ID,
			Ikid:       issuer.Skid,
			CrlNumber:  m.CrlNumber,
			ThisUpdate: m.ThisUpdate,
			NextUpdate: m.NextUpdate,
			Issuer:     issuer.Subject,
			Pem:        "other publisher",
			CreatedAt:  xdb.UTC(time.Now()),
		}
		return nil, errors.WithStack(db.ErrStaleCrlNumber)
	}
	if m.CrlNumber <= issuer.CrlNumber {
		return nil, errors.WithStack(db.ErrStaleCrlNumber)
	}
	res := *m
	res.OrgID = issuer.OrgID
	res.ProjectID = issuer.ProjectID
	res.Issuer = issuer.Subject
	if err := res.Validate(); err != nil {
		return nil, err
	}
	if cur, ok := f.crls[m.Ikid]; ok {
		res.ID = cur.ID
		res.CreatedAt = cur.CreatedAt
	} else {
		res.ID = f.id()
		res.CreatedAt = xdb.UTC(time.Now())
	}
	issuer.CrlNumber = res.CrlNumber
	f.crls[res.Ikid] = &res
	out := res
	return &out, nil
}

// setCrlNextUpdate moves the next update of the current CRL of the issuer,
// to make it due or not
func (f *fakeDb) setCrlNextUpdate(ikid string, nextUpdate time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.crls[ikid].NextUpdate = xdb.UTC(nextUpdate)
}

// deleteIssuer removes a stored issuer, as the deletion of its org does
func (f *fakeDb) deleteIssuer(id xdb.ID) {
	f.mu.Lock()
	defer f.mu.Unlock()
	delete(f.issuers, id.UInt64())
}

// setIssuerKey gives a stored issuer the reference of the key of the row, as
// a reference that came to name another key does
func (f *fakeDb) setIssuerKey(id xdb.ID, key *model.Issuer) {
	f.mu.Lock()
	defer f.mu.Unlock()
	m := f.issuers[id.UInt64()]
	m.KeyID = key.KeyID
	m.KeyProtected = key.KeyProtected
	// a later version of the row, as every update of the DB makes
	m.UpdatedAt = xdb.UTC(m.UpdatedAt.UTC().Add(time.Millisecond))
}

// setIssuerStatus changes the status of a stored issuer
func (f *fakeDb) setIssuerStatus(id xdb.ID, status pb.IssuerStatus_Enum) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.issuers[id.UInt64()].Status = status
}

// setIssuerNotAfter changes the expiry of a stored issuer
// relabelIssuer gives the issuer the label of another one, as a renewal does
func (f *fakeDb) relabelIssuer(id xdb.ID, label string) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.issuers[id.UInt64()].Label = label
}

func (f *fakeDb) setIssuerNotAfter(id xdb.ID, notAfter time.Time) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.issuers[id.UInt64()].NotAfter = xdb.UTC(notAfter)
}

// ListSignedIssuers returns a page of the issuers that name the CA, have one
// of the serial numbers and were not reported for the CRL
func (f *fakeDb) ListSignedIssuers(ctx context.Context, req *query.ListSignedIssuersRequest) (*model.SignedIssuerResult, error) {
	if err := cmp.Or(ctx.Err(), f.enter("ListSignedIssuers"), req.Validate()); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var rows []*model.SignedIssuer
	for id, m := range f.issuers {
		if m.Issuer == req.Issuer && slices.Contains(req.SerialNumbers, m.SerialNumber) &&
			slices.Contains(req.Statuses, m.Status) && f.reports[id] < req.CrlNumber {
			rows = append(rows, &model.SignedIssuer{
				ID:           m.ID,
				OrgID:        m.OrgID,
				ProjectID:    m.ProjectID,
				Label:        m.Label,
				Status:       m.Status,
				SerialNumber: m.SerialNumber,
				Pem:          m.Pem,
			})
		}
	}
	var res model.SignedIssuerResult
	res.Rows = page(rows, func(m *model.SignedIssuer) uint64 { return m.ID.UInt64() }, req.Limit, req.Cursor, &res.HasNextPage, &res.Cursor)
	return &res, nil
}

// ReportRevokedIssuer records the event and the number of the CRL as the DB
// does: once for a number, while the issuer has one of the statuses
func (f *fakeDb) ReportRevokedIssuer(ctx context.Context, req *query.ReportRevokedIssuerRequest, evt *model.Event) (bool, error) {
	if err := cmp.Or(ctx.Err(), f.enter("ReportRevokedIssuer"), req.Validate(), evt.Validate()); err != nil {
		return false, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.eventErrOrg != 0 && evt.OrgID.UInt64() == f.eventErrOrg {
		return false, errors.New("event not written")
	}
	m, ok := f.issuers[req.IssuerID]
	if !f.isCurrent(req.Crl) || !ok || !slices.Contains(req.Statuses, m.Status) || f.reports[req.IssuerID] >= req.Crl.CrlNumber {
		return false, nil
	}
	f.reports[req.IssuerID] = req.Crl.CrlNumber
	f.events = append(f.events, evt)
	return true, nil
}

// storeCrl stores the CRL of an upstream CA as an import does: the row of a
// CA keeps its ID
func (f *fakeDb) storeCrl(m *model.Crl) {
	f.mu.Lock()
	defer f.mu.Unlock()
	if current, ok := f.crls[m.Ikid]; ok {
		m.ID = current.ID
	} else {
		m.ID = f.id()
	}
	f.crls[m.Ikid] = m
}

// isCurrent tells whether the CRL is the stored one
func (f *fakeDb) isCurrent(crl query.StoredCrl) bool {
	m, ok := f.crls[crl.Ikid]
	return ok && m.ID.UInt64() == crl.ID && m.CrlNumber == crl.CrlNumber
}

// ListUnreportedCrls lists the CRLs that are newer than the last reported one
func (f *fakeDb) ListUnreportedCrls(ctx context.Context, req *query.ListUnreportedCrlsRequest) (*model.UnreportedCrlResult, error) {
	if err := cmp.Or(ctx.Err(), f.enter("ListUnreportedCrls")); err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	var rows []*model.UnreportedCrl
	for ikid, m := range f.crls {
		if f.reported[ikid] < m.CrlNumber {
			rows = append(rows, &model.UnreportedCrl{
				ID:   m.ID,
				Ikid: ikid,
			})
		}
	}
	var res model.UnreportedCrlResult
	res.Rows = page(rows, func(m *model.UnreportedCrl) uint64 { return m.ID.UInt64() }, req.Limit, req.Cursor, &res.HasNextPage, &res.Cursor)
	return &res, nil
}

func (f *fakeDb) SetCrlReported(ctx context.Context, crl query.StoredCrl) error {
	if err := cmp.Or(ctx.Err(), f.enter("SetCrlReported"), crl.Validate()); err != nil {
		return err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	if f.isCurrent(crl) {
		f.reported[crl.Ikid] = crl.CrlNumber
	}
	return nil
}
