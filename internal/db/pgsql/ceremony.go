package pgsql

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
)

// UniqueCeremonyApproval is the decision of a person about a ceremony: a
// person decides once
const UniqueCeremonyApproval = "unique_ceremony_approval_principal"

// ErrCeremonyState is returned by a move of a ceremony that is not in the
// state the move starts from: it was moved in the meantime, it has expired,
// an execution holds it, or the digest is not the one of its request
var ErrCeremonyState = errors.New("ceremony is not in the state of the request")

// SetPolicy sets the approval policy of an org, or of a project: the row of
// the scope is created or its approvals and time to wait are replaced; the
// row ID and creation time of a replaced policy are kept
func (p *Provider) SetPolicy(ctx context.Context, m *model.CaPolicy) (*model.CaPolicy, error) {
	im := *m
	if im.ID.IsZero() {
		im.ID = p.NextID()
	}
	err := xdb.Validate(&im)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	q, name := query.SetPolicy()
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.CaPolicy](ctx, p, q,
		im.ID,
		im.OrgID,
		im.ProjectID,
		im.Approvals,
		im.CeremonyTTL,
	)
	if err != nil {
		p.CheckErrIDConflict(ctx, err, im.ID.UInt64())
		return nil, err
	}
	return res, nil
}

// GetPolicy returns the approval policy that applies to a scope: the row of
// the project when it has one, else the row of the org; not found when
// neither is set, and the caller takes the default. The org is required
// (query.ErrOrgRequired), a zero projectID is the org scope.
func (p *Provider) GetPolicy(ctx context.Context, orgID, projectID uint64) (*model.CaPolicy, error) {
	req := &query.GetPolicyRequest{
		OrgID:     orgID,
		ProjectID: projectID,
	}
	err := xdb.Validate(req)
	if err != nil {
		return nil, err
	}
	qp := req.QueryParams()
	q, name := query.GetPolicy(qp)
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.CaPolicy](ctx, p, q, qp.Args()...)
	if err != nil {
		return nil, xdb.CheckNotFoundError(err, schema.CaPolicyTableInfo.Name, fmt.Sprintf("%d/%d", orgID, projectID))
	}
	return res, nil
}

// RegisterCeremony inserts a ceremony with the decision of the one who
// asked for it, in one transaction: a ceremony is never stored without its
// first approval
func (p *Provider) RegisterCeremony(ctx context.Context, m *model.Ceremony, approval *model.CeremonyApproval) (*model.Ceremony, error) {
	if approval == nil {
		return nil, errors.New("the approval of the requester is required")
	}
	im := *m
	if im.ID.IsZero() {
		im.ID = p.NextID()
	}
	err := xdb.Validate(&im)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	first := *approval
	first.CeremonyID = im.ID
	first.OrgID = im.OrgID
	first.Digest = im.Digest
	if first.ID.IsZero() {
		first.ID = p.NextID()
	}
	err = xdb.Validate(&first)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	defer DbMeasureSince(time.Now())

	tx, err := p.BeginTx(ctx, nil)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	defer func() {
		err := tx.Close()
		if err != nil {
			logger.ContextKV(ctx, xlog.ERROR, "reason", "close", "err", err.Error())
		}
	}()

	txProvider := tx.(*Provider)
	q, _ := query.RegisterCeremony()
	res, err := xdb.QueryRow[model.Ceremony](ctx, txProvider, q,
		im.ID,
		im.OrgID,
		im.ProjectID,
		im.Type,
		im.Status,
		im.Label,
		im.Description,
		im.Request,
		im.Digest,
		im.Preview,
		im.Required,
		im.RequestedBy,
		im.Requester,
		im.ExpiresAt,
	)
	if err != nil {
		p.CheckErrIDConflict(ctx, err, im.ID.UInt64())
		return nil, err
	}
	_, err = txProvider.registerCeremonyApproval(ctx, &first)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to register approval")
	}

	err = tx.Commit()
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return res, nil
}

// registerCeremonyApproval inserts a decision; RegisterCeremony and
// DecideCeremony call it on their transaction
func (p *Provider) registerCeremonyApproval(ctx context.Context, m *model.CeremonyApproval) (*model.CeremonyApproval, error) {
	q, _ := query.RegisterCeremonyApproval()
	res, err := xdb.QueryRow[model.CeremonyApproval](ctx, p, q,
		m.ID,
		m.CeremonyID,
		m.OrgID,
		m.Principal,
		m.Email,
		m.Decision,
		m.Comment,
		m.Digest,
	)
	if err != nil {
		return nil, err
	}
	return res, nil
}

// GetCeremony returns a ceremony by ID
func (p *Provider) GetCeremony(ctx context.Context, id uint64) (*model.Ceremony, error) {
	q, name := query.GetRowByID(&schema.CeremonyTableInfo)
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Ceremony](ctx, p, q, id)
	if err != nil {
		return nil, xdb.CheckNotFoundError(err, schema.CeremonyTableInfo.Name, id)
	}
	return res, nil
}

// GetCeremonyApprovals returns the decisions for selected ceremonies,
// oldest first. The list is bounded by the caller: a ceremony, or a
// page of them.
func (p *Provider) GetCeremonyApprovals(ctx context.Context, req *query.GetCeremonyApprovalsRequest) (model.CeremonyApprovalSlice, error) {
	err := xdb.Validate(req)
	if err != nil {
		return nil, err
	}
	if len(req.CeremonyIDs) == 0 {
		return nil, nil
	}
	qp := req.QueryParams()
	q, name := query.GetCeremonyApprovals(qp)
	defer DbMeasureQuerySince(name, time.Now())

	var res model.CeremonyApprovalSlice
	for m, err := range xdb.QueryRows[model.CeremonyApproval](ctx, p, q, qp.Args()...) {
		if err != nil {
			return nil, err
		}
		res = append(res, m)
	}
	return res, nil
}

// ListCeremonies lists ceremonies, newest first; the request names its org
// scope
func (p *Provider) ListCeremonies(ctx context.Context, req *query.ListCeremoniesRequest) (*model.CeremonyResult, error) {
	err := xdb.Validate(req)
	if err != nil {
		return nil, err
	}
	qp := req.QueryParams()
	q, name := query.ListCeremonies(qp)
	defer DbMeasureQuerySince(name, time.Now())

	var rs model.CeremonyResult
	err = xdb.ExecuteQueryWithCursor(ctx, p, ceremonyCursor, &rs, q, qp)
	if err != nil {
		return nil, err
	}
	return &rs, nil
}

// ceremonyCursor returns the cursor of the page after the row
func ceremonyCursor(last *model.Ceremony) string {
	return query.EncodeCursor(last.ID)
}

// DecideCeremony records the decision of a person about a Pending ceremony
// and moves it, in one transaction that locks the ceremony, so that two
// decisions at once are counted one after the other: a refusal makes it
// Rejected, and the approval that reaches the number the ceremony requires
// makes it Approved. The decision names the ceremony, its org and the
// digest the person saw. A ceremony that is not Pending, that has expired
// or that has another digest fails with ErrCeremonyState; a person who
// already decided, with a violation of UniqueCeremonyApproval.
func (p *Provider) DecideCeremony(ctx context.Context, m *model.CeremonyApproval) (*model.Ceremony, error) {
	im := *m
	if im.ID.IsZero() {
		im.ID = p.NextID()
	}
	err := xdb.Validate(&im)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	defer DbMeasureSince(time.Now())

	tx, err := p.BeginTx(ctx, nil)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	defer func() {
		err := tx.Close()
		if err != nil {
			logger.ContextKV(ctx, xlog.ERROR, "reason", "close", "err", err.Error())
		}
	}()

	txProvider := tx.(*Provider)
	q, _ := query.LockPendingCeremony()
	row, err := xdb.QueryRow[model.Ceremony](ctx, txProvider, q,
		im.CeremonyID,
		im.OrgID,
		pb.CeremonyStatus_Pending,
		im.Digest,
	)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.WithStack(ErrCeremonyState)
		}
		return nil, err
	}
	_, err = txProvider.registerCeremonyApproval(ctx, &im)
	if err != nil {
		return nil, err
	}

	status := row.Status
	if im.Decision == pb.ApprovalDecision_Rejected {
		status = pb.CeremonyStatus_Rejected
	} else {
		var approved uint32
		q, _ = query.CountCeremonyApprovals()
		err = txProvider.QueryRowContext(ctx, q, im.CeremonyID, pb.ApprovalDecision_Approved).Scan(&approved)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		if approved >= row.Required {
			status = pb.CeremonyStatus_Approved
		}
	}
	q, _ = query.DecideCeremony()
	res, err := xdb.QueryRow[model.Ceremony](ctx, txProvider, q, status, im.CeremonyID, im.OrgID)
	if err != nil {
		return nil, err
	}

	err = tx.Commit()
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return res, nil
}

// UpdateCeremonyStatus moves a ceremony that waits and that no execution
// holds from one of the statuses of the request to another; a ceremony
// that is not in one of them, that has expired or that is being executed
// fails with ErrCeremonyState
func (p *Provider) UpdateCeremonyStatus(ctx context.Context, req *query.UpdateCeremonyStatusRequest) (*model.Ceremony, error) {
	err := xdb.Validate(req)
	if err != nil {
		return nil, err
	}
	q, name := query.UpdateCeremonyStatus()
	defer DbMeasureQuerySince(name, time.Now())

	return p.moveCeremony(ctx, q, req.Args()...)
}

// ClaimCeremony takes the lease of the execution of a ceremony that waits
// in one of the statuses of the request: of the calls that ask at once one
// gets the row, with the end of its lease, and the others fail with
// ErrCeremonyState, as a ceremony that has expired does. A lease that
// lapsed, of a process that died, lets the ceremony be claimed again.
func (p *Provider) ClaimCeremony(ctx context.Context, req *query.ClaimCeremonyRequest) (*model.Ceremony, error) {
	err := xdb.Validate(req)
	if err != nil {
		return nil, err
	}
	if req.Lease <= 0 {
		return nil, errors.New("the lease is required")
	}
	q, name := query.ClaimCeremony()
	defer DbMeasureQuerySince(name, time.Now())

	return p.moveCeremony(ctx, q, req.Args()...)
}

// CompleteCeremony records the result of the execution of a claimed
// ceremony and releases its lease. Only the current claim may finish,
// otherwise the write fails with ErrCeremonyState.
func (p *Provider) CompleteCeremony(ctx context.Context, req *query.CompleteCeremonyRequest) (*model.Ceremony, error) {
	err := xdb.Validate(req)
	if err != nil {
		return nil, err
	}
	if req.Status != pb.CeremonyStatus_Executed && req.Status != pb.CeremonyStatus_Failed {
		return nil, errors.Errorf("invalid status of an execution: %s", req.Status.String())
	}
	if req.LockedUntil.IsZero() {
		return nil, errors.New("the lease is required")
	}
	if len(req.Error) > model.MaxLenForDescription {
		return nil, errors.Errorf("invalid error length: %d", len(req.Error))
	}
	qp := req.QueryParams()
	q, name := query.CompleteCeremony(qp)
	defer DbMeasureQuerySince(name, time.Now())

	return p.moveCeremony(ctx, q, qp.Args()...)
}

// moveCeremony runs a conditional update of a ceremony and returns its row,
// or ErrCeremonyState when the condition kept no row
func (p *Provider) moveCeremony(ctx context.Context, q string, args ...any) (*model.Ceremony, error) {
	res, err := xdb.QueryRow[model.Ceremony](ctx, p, q, args...)
	if err != nil {
		if errors.Is(err, sql.ErrNoRows) {
			return nil, errors.WithStack(ErrCeremonyState)
		}
		return nil, err
	}
	return res, nil
}
