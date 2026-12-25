package query

import (
	"slices"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xdb/xsql"
	"github.com/lib/pq"
)

// Flags of the status filter of a list of ceremonies, which depends on the
// time: a ceremony that waits past its expires_at is Expired, though its
// row is not rewritten
const (
	// ceremonyWaitingFlag keeps the rows that still wait: expires_at is
	// ahead
	ceremonyWaitingFlag int32 = 2
	// ceremonyExpiredFlag keeps the rows that waited when expires_at passed
	ceremonyExpiredFlag int32 = 3
)

// Predicates of the ceremony queries
const (
	// ceremonyNotExpiredExpr keeps a ceremony that still waits
	ceremonyNotExpiredExpr = "expires_at > Now()"
	// ceremonyExpiredExpr keeps a ceremony whose time to wait has passed
	ceremonyExpiredExpr = "expires_at <= Now()"
	// ceremonyNotLockedExpr keeps a ceremony no execution holds: there is
	// no lease, or the lease has lapsed
	ceremonyNotLockedExpr = "(locked_until IS NULL OR locked_until < Now())"
	// ceremonyLeaseExpr is the end of a new lease, a number of seconds
	// after now
	ceremonyLeaseExpr = "Now() + make_interval(secs => ?)"
)

// SetPolicy returns SQL query to set the approval policy of a scope: the
// row of the org and project is created, or its approvals and time to wait
// are replaced
func SetPolicy(args ...any) (string, string) {
	const key = "SetPolicy"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.CaPolicyTableInfo.
			InsertInto().
			Clause(`ON CONFLICT ON CONSTRAINT unique_ca_policy_org_project DO UPDATE SET
	approvals = EXCLUDED.approvals,
	ceremony_ttl = EXCLUDED.ceremony_ttl,
	updated_at = Now()`).
			Returning(schema.CaPolicyTableInfo.AllColumns())
		q.NewRow().
			Set(schema.CaPolicy.ID.Name, nil).
			Set(schema.CaPolicy.OrgID.Name, nil).
			Set(schema.CaPolicy.ProjectID.Name, nil).
			Set(schema.CaPolicy.Approvals.Name, nil).
			Set(schema.CaPolicy.CeremonyTTL.Name, nil).
			SetExpr(schema.CaPolicy.CreatedAt.Name, exprNow).
			SetExpr(schema.CaPolicy.UpdatedAt.Name, exprNow)
		return q
	})
}

// GetPolicyRequest specifies the scope whose approval policy applies: the
// row of the project when it has one, else the row of the org. The org is
// required; a zero ProjectID is the org scope.
type GetPolicyRequest struct {
	OrgID     uint64
	ProjectID uint64
}

// Validate returns ErrOrgRequired when the request names no org
func (r *GetPolicyRequest) Validate() error {
	return CheckOrg(r.OrgID)
}

// QueryParams returns the query params builder
func (r *GetPolicyRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("GetPolicy")
	b.Set(schema.CaPolicy.OrgID.Position, r.OrgID)
	if r.ProjectID != 0 {
		b.Set(schema.CaPolicy.ProjectID.Position, r.ProjectID)
	}
	return b
}

// GetPolicy returns SQL query to read the policy that applies to a scope:
// for a project its own row comes before the row of the org, and the
// caller takes the first
func GetPolicy(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.CaPolicyTableInfo.Select().
			Where(orgIsExpr, nil)
		if p.IsSet(schema.CaPolicy.ProjectID.Position) {
			q.Where("("+projectIDColumn+" IS NULL OR "+projectIDColumn+" = ?)", nil).
				OrderBy(projectIDColumn + " ASC NULLS LAST")
		} else {
			q.Where(projectIDColumn + " IS NULL")
		}
		return q
	})
}

// RegisterCeremony returns SQL query to create a ceremony
func RegisterCeremony(args ...any) (string, string) {
	const key = "RegisterCeremony"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.CeremonyTableInfo.
			InsertInto().
			Returning(schema.CeremonyTableInfo.AllColumns())
		q.NewRow().
			Set(schema.Ceremony.ID.Name, nil).
			Set(schema.Ceremony.OrgID.Name, nil).
			Set(schema.Ceremony.ProjectID.Name, nil).
			Set(schema.Ceremony.Type.Name, nil).
			Set(schema.Ceremony.Status.Name, nil).
			Set(schema.Ceremony.Label.Name, nil).
			Set(schema.Ceremony.Description.Name, nil).
			Set(schema.Ceremony.Request.Name, nil).
			Set(schema.Ceremony.Digest.Name, nil).
			Set(schema.Ceremony.Preview.Name, nil).
			Set(schema.Ceremony.Required.Name, nil).
			Set(schema.Ceremony.RequestedBy.Name, nil).
			Set(schema.Ceremony.Requester.Name, nil).
			Set(schema.Ceremony.ExpiresAt.Name, nil).
			SetExpr(schema.Ceremony.CreatedAt.Name, exprNow).
			SetExpr(schema.Ceremony.UpdatedAt.Name, exprNow)
		return q
	})
}

// RegisterCeremonyApproval returns SQL query to record the decision of a
// person about a ceremony
func RegisterCeremonyApproval(args ...any) (string, string) {
	const key = "RegisterCeremonyApproval"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.CeremonyApprovalTableInfo.
			InsertInto().
			Returning(schema.CeremonyApprovalTableInfo.AllColumns())
		q.NewRow().
			Set(schema.CeremonyApproval.ID.Name, nil).
			Set(schema.CeremonyApproval.CeremonyID.Name, nil).
			Set(schema.CeremonyApproval.OrgID.Name, nil).
			Set(schema.CeremonyApproval.Principal.Name, nil).
			Set(schema.CeremonyApproval.Email.Name, nil).
			Set(schema.CeremonyApproval.Decision.Name, nil).
			Set(schema.CeremonyApproval.Comment.Name, nil).
			Set(schema.CeremonyApproval.Digest.Name, nil).
			SetExpr(schema.CeremonyApproval.CreatedAt.Name, exprNow)
		return q
	})
}

// LockPendingCeremony returns SQL query to lock a ceremony for a decision,
// in the transaction that records it: the row of the org that is Pending,
// still waits and has the digest. The arguments are the ceremony ID, the
// org, the Pending status and the digest.
func LockPendingCeremony(args ...any) (string, string) {
	const key = "LockPendingCeremony"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.CeremonyTableInfo.Select().
			Where(schema.Ceremony.ID.Name+" = ?", nil).
			Where(orgIsExpr, nil).
			Where(schema.Ceremony.Status.Name+" = ?", nil).
			Where(schema.Ceremony.Digest.Name+" = ?", nil).
			Where(ceremonyNotExpiredExpr).
			ForUpdate()
	})
}

// CountCeremonyApprovals returns SQL query to count the decisions of a kind
// about a ceremony. The arguments are the ceremony ID and the decision.
func CountCeremonyApprovals(args ...any) (string, string) {
	const key = "CountCeremonyApprovals"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.CeremonyApprovalTableInfo.Select(exprCount).
			Where(schema.CeremonyApproval.CeremonyID.Name+" = ?", nil).
			Where(schema.CeremonyApproval.Decision.Name+" = ?", nil)
	})
}

// DecideCeremony returns SQL query to move a locked ceremony after a
// decision, or to keep its status, and to set the time of the move. The
// arguments are the status, the ceremony ID and the org.
func DecideCeremony(args ...any) (string, string) {
	const key = "DecideCeremony"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.CeremonyTableInfo.
			Update().
			Set(schema.Ceremony.Status.Name, nil).
			SetExpr(schema.Ceremony.UpdatedAt.Name, exprNow).
			Where(schema.Ceremony.ID.Name+" = ?", nil).
			Where(orgIsExpr, nil).
			Returning(schema.CeremonyTableInfo.AllColumns())
	})
}

// GetCeremonyApprovalsRequest bounds decisions to one ceremony or a page
// of globally unique ceremony IDs.
type GetCeremonyApprovalsRequest struct {
	OrgID uint64
	// AllOrgs allows an operator page to span orgs when OrgID is zero.
	AllOrgs     bool
	CeremonyIDs []uint64
}

// Validate requires an org unless the caller explicitly selected every org.
func (r *GetCeremonyApprovalsRequest) Validate() error {
	if r.AllOrgs {
		return nil
	}
	return CheckOrg(r.OrgID)
}

// QueryParams binds the optional org and the required page of ceremony IDs.
func (r *GetCeremonyApprovalsRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("GetCeremonyApprovals")
	setOrgScope(b, schema.CeremonyApproval.OrgID.Position, r.OrgID)
	b.AddArgs(idArray(r.CeremonyIDs))
	return b
}

// GetCeremonyApprovals reads the decisions for one page, oldest first.
func GetCeremonyApprovals(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	return xsql.Postgres.GetOrCreateQuery(p.Name(), func(name string) xsql.Builder {
		q := schema.CeremonyApprovalTableInfo.Select()
		whereOrgScope(q, p, schema.CeremonyApproval.OrgID.Position)
		return q.Where(schema.CeremonyApproval.CeremonyID.Name+" = ANY(?)", nil).
			OrderBy(schema.CeremonyApproval.ID.Name + " ASC")
	})
}

// UpdateCeremonyStatusRequest defines request to move a ceremony that waits
// and that no execution holds from one of the statuses to another: a
// ceremony that was moved in the meantime, that has expired or that is
// being executed is not found
type UpdateCeremonyStatusRequest struct {
	ID uint64
	// OrgID is the org of the ceremony; a ceremony of another org is not
	// found
	OrgID uint64
	// From are the statuses the ceremony may be in
	From []pb.CeremonyStatus_Enum
	// Status is the status to move to
	Status pb.CeremonyStatus_Enum
}

// Validate returns ErrOrgRequired when the request names no org
func (r *UpdateCeremonyStatusRequest) Validate() error {
	return CheckOrg(r.OrgID)
}

// Args returns the arguments of UpdateCeremonyStatus
func (r *UpdateCeremonyStatusRequest) Args() []any {
	return []any{r.Status, r.ID, r.OrgID, statusArray(r.From)}
}

// UpdateCeremonyStatus returns SQL query to move a ceremony that waits and
// that no execution holds. The arguments are the new status, the ceremony
// ID, the org and the array of statuses it may be in.
func UpdateCeremonyStatus(args ...any) (string, string) {
	const key = "UpdateCeremonyStatus"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.CeremonyTableInfo.
			Update().
			Set(schema.Ceremony.Status.Name, nil).
			SetExpr(schema.Ceremony.UpdatedAt.Name, exprNow).
			Where(schema.Ceremony.ID.Name+" = ?", nil).
			Where(orgIsExpr, nil).
			Where(schema.Ceremony.Status.Name+" = ANY(?)", nil).
			Where(ceremonyNotExpiredExpr).
			Where(ceremonyNotLockedExpr).
			Returning(schema.CeremonyTableInfo.AllColumns())
	})
}

// ClaimCeremonyRequest defines request to take the lease of the execution
// of a ceremony: of the calls that ask at once, one gets it
type ClaimCeremonyRequest struct {
	ID uint64
	// OrgID is the org of the ceremony; a ceremony of another org is not
	// found
	OrgID uint64
	// From are the statuses a ceremony is executed from
	From []pb.CeremonyStatus_Enum
	// Lease is how long the execution holds the ceremony; when it lapses
	// the ceremony can be claimed again
	Lease time.Duration
}

// Validate returns ErrOrgRequired when the request names no org
func (r *ClaimCeremonyRequest) Validate() error {
	return CheckOrg(r.OrgID)
}

// Args returns the arguments of ClaimCeremony
func (r *ClaimCeremonyRequest) Args() []any {
	return []any{r.Lease.Seconds(), r.ID, r.OrgID, statusArray(r.From)}
}

// ClaimCeremony returns SQL query to take the lease of the execution of a
// ceremony that waits and that no execution holds. The arguments are the
// seconds of the lease, the ceremony ID, the org and the array of statuses
// it is executed from.
func ClaimCeremony(args ...any) (string, string) {
	const key = "ClaimCeremony"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.CeremonyTableInfo.
			Update().
			SetExpr(schema.Ceremony.LockedUntil.Name, ceremonyLeaseExpr, nil).
			SetExpr(schema.Ceremony.UpdatedAt.Name, exprNow).
			Where(schema.Ceremony.ID.Name+" = ?", nil).
			Where(orgIsExpr, nil).
			Where(schema.Ceremony.Status.Name+" = ANY(?)", nil).
			Where(ceremonyNotExpiredExpr).
			Where(ceremonyNotLockedExpr).
			Returning(schema.CeremonyTableInfo.AllColumns())
	})
}

// CompleteCeremonyRequest defines request to record the result of the
// execution of a claimed ceremony and to release its lease
type CompleteCeremonyRequest struct {
	ID uint64
	// OrgID is the org of the ceremony
	OrgID uint64
	// Status is Executed, or Failed
	Status pb.CeremonyStatus_Enum
	// RefID is what the execution made or changed; zero for none
	RefID uint64
	// Error is why the execution failed; empty for Executed
	Error string
	// ExecutedBy is the email of the one who executed
	ExecutedBy string
	// LockedUntil identifies the claim for both success and failure.
	LockedUntil xdb.Time
}

// Validate returns ErrOrgRequired when the request names no org
func (r *CompleteCeremonyRequest) Validate() error {
	return CheckOrg(r.OrgID)
}

// QueryParams returns the query params builder
func (r *CompleteCeremonyRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("CompleteCeremony")
	b.AddArgs(r.Status, xdb.NewID(r.RefID), r.Error, r.ExecutedBy, r.ID, r.OrgID)
	b.AddArgs(r.LockedUntil, pb.CeremonyStatus_Executed)
	return b
}

// CompleteCeremony returns SQL query to record the result of an execution
// and to release the lease
func CompleteCeremony(args ...any) (string, string) {
	return xsql.Postgres.GetOrCreateQuery("CompleteCeremony", func(name string) xsql.Builder {
		return schema.CeremonyTableInfo.Update().
			Set(schema.Ceremony.Status.Name, nil).
			Set(schema.Ceremony.RefID.Name, nil).
			Set(schema.Ceremony.Error.Name, nil).
			Set(schema.Ceremony.ExecutedBy.Name, nil).
			SetExpr(schema.Ceremony.ExecutedAt.Name, exprNow).
			SetExpr(schema.Ceremony.LockedUntil.Name, exprNull).
			SetExpr(schema.Ceremony.UpdatedAt.Name, exprNow).
			Where(schema.Ceremony.ID.Name+" = ?", nil).
			Where(orgIsExpr, nil).
			Where(schema.Ceremony.LockedUntil.Name+" = ?", nil).
			Where(schema.Ceremony.Status.Name+" <> ?", nil).
			Returning(schema.CeremonyTableInfo.AllColumns())
	})
}

// ListCeremoniesRequest defines request to list ceremonies, newest first.
// The request names its org scope: OrgID or AllOrgs; without ProjectID the
// ceremonies of every scope of the org are returned.
type ListCeremoniesRequest struct {
	// OrgID limits the result to the org
	OrgID uint64
	// AllOrgs returns the ceremonies of every org when OrgID is zero
	AllOrgs bool
	// ProjectID limits the result to the project
	ProjectID uint64
	// ProjectIDs limits the result to the org-wide rows and the rows of the
	// projects, for a caller with grants in some projects only; nil applies
	// no project filter and an empty list keeps the org-wide rows.
	// ProjectID takes precedence.
	ProjectIDs []uint64
	// Status limits the result to the status at the time of the query:
	// Pending, Approved and Failed keep the rows that still wait, and
	// Expired the rows that waited when their time passed
	Status pb.CeremonyStatus_Enum
	// Type limits the result to the operation
	Type pb.CeremonyType_Enum
	// Limit specifies maximum number of records to return
	Limit uint32
	// Cursor specifies the position of the page, zero for the first
	Cursor Cursor
}

// Validate returns ErrOrgScopeRequired when the request names no org scope
func (r *ListCeremoniesRequest) Validate() error {
	return checkListScope(r.OrgID, r.AllOrgs)
}

// QueryParams returns the query params builder
func (r *ListCeremoniesRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("ListCeremonies")
	setOrgScope(b, schema.Ceremony.OrgID.Position, r.OrgID)
	setProjectScope(b, schema.Ceremony.ProjectID.Position, r.ProjectID, pb.Scope_Undefined)
	setVisibleProjects(b, schema.Ceremony.ProjectID.Position, r.ProjectIDs)
	switch r.Status {
	case pb.CeremonyStatus_Unknown:
	case pb.CeremonyStatus_Expired:
		b.Set(schema.Ceremony.Status.Position, statusArray(ceremonyWaits))
		addFlag(b, ceremonyExpiredFlag)
	case pb.CeremonyStatus_Pending, pb.CeremonyStatus_Approved, pb.CeremonyStatus_Failed:
		b.Set(schema.Ceremony.Status.Position, statusArray([]pb.CeremonyStatus_Enum{r.Status}))
		addFlag(b, ceremonyWaitingFlag)
	default:
		b.Set(schema.Ceremony.Status.Position, statusArray([]pb.CeremonyStatus_Enum{r.Status}))
	}
	if r.Type != pb.CeremonyType_Unknown {
		b.Set(schema.Ceremony.Type.Position, r.Type)
	}
	setPage(b, r.Limit, r.Cursor)
	return b
}

// ceremonyWaits are the statuses of a ceremony that still waits for a move
var ceremonyWaits = []pb.CeremonyStatus_Enum{
	pb.CeremonyStatus_Pending,
	pb.CeremonyStatus_Approved,
	pb.CeremonyStatus_Failed,
}

// addFlag adds a flag to the ones the query params carry: SetFlags replaces
// them, and a list limited to the visible projects already has one
func addFlag(b *xdb.QueryParamsBuilder, flag int32) {
	b.SetFlags(append(slices.Clone(b.GetFlags()), flag)...)
}

// statusArray returns the argument of an `= ANY(?)` filter on the status
// column of a ceremony
func statusArray(statuses []pb.CeremonyStatus_Enum) pq.Int32Array {
	res := make(pq.Int32Array, len(statuses))
	for i, s := range statuses {
		res[i] = int32(s)
	}
	return res
}

// ListCeremonies returns SQL query to list ceremonies, newest first. It is
// served by idx_ceremony_org_id, or by idx_ceremony_org_project_id for a
// project; the status and the type filter the rows the index returns.
func ListCeremonies(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.CeremonyTableInfo.Select()
		whereTenancy(q, p, schema.Ceremony.OrgID.Position, schema.Ceremony.ProjectID.Position)
		if p.IsSet(schema.Ceremony.Status.Position) {
			q.Where(schema.Ceremony.Status.Name+" = ANY(?)", nil)
			for _, flag := range p.GetFlags() {
				switch flag {
				case ceremonyWaitingFlag:
					q.Where(ceremonyNotExpiredExpr)
				case ceremonyExpiredFlag:
					q.Where(ceremonyExpiredExpr)
				}
			}
		}
		if p.IsSet(schema.Ceremony.Type.Position) {
			q.Where(schema.Ceremony.Type.Name+" = ?", nil)
		}
		pageByIDDesc(q, p)
		return q
	})
}

// LockAuthorityPolicy locks the org before reading either policy. Operations
// can share the lock, but a change of what they check, a policy, a key provider
// or a profile, requires exclusive access.
func LockAuthorityPolicy(exclusive bool) string {
	const org = "SELECT id FROM trustyca.org WHERE id = $1"
	if exclusive {
		return org + " FOR UPDATE"
	}
	return org + " FOR SHARE"
}
