package query_test

import (
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_PolicyQuery(t *testing.T) {
	t.Parallel()

	assert.Equal(t, "SELECT id FROM trustyca.org WHERE id = $1 FOR SHARE", query.LockAuthorityPolicy(false))
	assert.Equal(t, "SELECT id FROM trustyca.org WHERE id = $1 FOR UPDATE", query.LockAuthorityPolicy(true))
	policyColumns := schema.CaPolicyTableInfo.AllColumns()
	check(t, []tcase{
		{
			query.SetPolicy, nil,
			`INSERT INTO trustyca.ca_policy 
( id, org_id, project_id, approvals, ceremony_ttl, created_at, updated_at 
) VALUES ( $1, $2, $3, $4, $5, Now(), Now() 
) 
ON CONFLICT ON CONSTRAINT unique_ca_policy_org_project DO UPDATE SET
	approvals = EXCLUDED.approvals,
	ceremony_ttl = EXCLUDED.ceremony_ttl,
	updated_at = Now() 
RETURNING ` + policyColumns,
		},
		{
			query.GetPolicy, []any{&query.GetPolicyRequest{OrgID: 1}},
			`SELECT ` + policyColumns + ` 
FROM trustyca.ca_policy 
WHERE org_id = $1 AND project_id IS NULL`,
		},
		{
			// the row of the project comes before the row of the org
			query.GetPolicy, []any{&query.GetPolicyRequest{OrgID: 1, ProjectID: 2}},
			`SELECT ` + policyColumns + ` 
FROM trustyca.ca_policy 
WHERE org_id = $1 AND (project_id IS NULL OR project_id = $2) 
ORDER BY project_id ASC NULLS LAST`,
		},
		{
			query.CountMembers, []any{&query.CountMembersRequest{OrgID: 1, Roles: []pb.Role_Enum{pb.Role_Admin}}},
			`SELECT COUNT(DISTINCT user_id) 
FROM trustyca.membership 
WHERE org_id = $1 AND role = ANY($2) AND project_id IS NULL`,
		},
		{
			query.CountMembers, []any{&query.CountMembersRequest{OrgID: 1, ProjectID: 2, Roles: []pb.Role_Enum{pb.Role_Admin}}},
			`SELECT COUNT(DISTINCT user_id) 
FROM trustyca.membership 
WHERE org_id = $1 AND role = ANY($2) AND (project_id IS NULL OR project_id = $3)`,
		},
	})

	assert.ErrorIs(t, (&query.GetPolicyRequest{}).Validate(), query.ErrOrgRequired)
	assert.NoError(t, (&query.GetPolicyRequest{OrgID: 1}).Validate())
	assert.ErrorIs(t, (&query.CountMembersRequest{}).Validate(), query.ErrOrgRequired)

	members := &query.CountMembersRequest{
		OrgID:     1,
		ProjectID: 2,
		Roles:     []pb.Role_Enum{pb.Role_Security, pb.Role_Admin},
	}
	assert.Equal(t,
		[]any{uint64(1), pq.Int32Array{int32(pb.Role_Security), int32(pb.Role_Admin)}, uint64(2)},
		members.QueryParams().Args())
}

func Test_CeremonyQuery(t *testing.T) {
	t.Parallel()

	cursor, err := query.ParseCursor(query.EncodeCursor(xdb.NewID(5)))
	require.NoError(t, err)

	columns := schema.CeremonyTableInfo.AllColumns()
	approvalColumns := schema.CeremonyApprovalTableInfo.AllColumns()
	lease := xdb.UTC(time.Date(2026, 12, 16, 10, 0, 0, 0, time.UTC))

	check(t, []tcase{
		{
			query.RegisterCeremony, nil,
			`INSERT INTO trustyca.ceremony 
( id, org_id, project_id, type, status, label, description, request, digest, preview, required, requested_by, requester, expires_at, created_at, updated_at 
) VALUES ( $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, Now(), Now() 
) 
RETURNING ` + columns,
		},
		{
			query.RegisterCeremonyApproval, nil,
			`INSERT INTO trustyca.ceremony_approval 
( id, ceremony_id, org_id, principal, email, decision, comment, digest, created_at 
) VALUES ( $1, $2, $3, $4, $5, $6, $7, $8, Now() 
) 
RETURNING ` + approvalColumns,
		},
		{
			query.LockPendingCeremony, nil,
			`SELECT ` + columns + ` 
FROM trustyca.ceremony 
WHERE id = $1 AND org_id = $2 AND status = $3 AND digest = $4 AND expires_at > Now() 
FOR UPDATE`,
		},
		{
			query.CountCeremonyApprovals, nil,
			`SELECT COUNT(*) 
FROM trustyca.ceremony_approval 
WHERE ceremony_id = $1 AND decision = $2`,
		},
		{
			query.DecideCeremony, nil,
			`UPDATE trustyca.ceremony 
SET status=$1, updated_at=Now() 
WHERE id = $2 AND org_id = $3 
RETURNING ` + columns,
		},
		{
			query.GetCeremonyApprovals, []any{&query.GetCeremonyApprovalsRequest{OrgID: 2}},
			`SELECT ` + approvalColumns + ` 
FROM trustyca.ceremony_approval 
WHERE org_id = $1 AND ceremony_id = ANY($2) 
ORDER BY id ASC`,
		},
		{
			// a ceremony that expired or that an execution holds is not moved
			query.UpdateCeremonyStatus, nil,
			`UPDATE trustyca.ceremony 
SET status=$1, updated_at=Now() 
WHERE id = $2 AND org_id = $3 AND status = ANY($4) AND expires_at > Now() AND (locked_until IS NULL OR locked_until < Now()) 
RETURNING ` + columns,
		},
		{
			query.ClaimCeremony, nil,
			`UPDATE trustyca.ceremony 
SET locked_until=Now() + make_interval(secs => $1), updated_at=Now() 
WHERE id = $2 AND org_id = $3 AND status = ANY($4) AND expires_at > Now() AND (locked_until IS NULL OR locked_until < Now()) 
RETURNING ` + columns,
		},
		{
			// Both outcomes use the same SQL and require the current claim.
			query.CompleteCeremony, []any{&query.CompleteCeremonyRequest{ID: 1, OrgID: 2, Status: pb.CeremonyStatus_Failed, LockedUntil: lease}},
			`UPDATE trustyca.ceremony 
SET status=$1, ref_id=$2, error=$3, executed_by=$4, executed_at=Now(), locked_until=NULL, updated_at=Now() 
WHERE id = $5 AND org_id = $6 AND locked_until = $7 AND status <> $8 
RETURNING ` + columns,
		},
		{
			query.ListCeremonies, []any{&query.ListCeremoniesRequest{OrgID: 1, Limit: 10}},
			`SELECT ` + columns + ` 
FROM trustyca.ceremony 
WHERE org_id = $1 
ORDER BY id DESC 
LIMIT $2 
OFFSET $3`,
		},
		{
			// a status that waits keeps the rows whose time has not passed
			query.ListCeremonies, []any{&query.ListCeremoniesRequest{OrgID: 1, ProjectID: 2, Status: pb.CeremonyStatus_Pending, Type: pb.CeremonyType_IssuerKey, Limit: 10, Cursor: cursor}},
			`SELECT ` + columns + ` 
FROM trustyca.ceremony 
WHERE org_id = $1 AND project_id = $2 AND status = ANY($3) AND expires_at > Now() AND type = $4 AND id < $5 
ORDER BY id DESC 
LIMIT $6`,
		},
		{
			// Expired is a row that waited when its time passed, also in a
			// list limited to the visible projects
			query.ListCeremonies, []any{&query.ListCeremoniesRequest{OrgID: 1, ProjectIDs: []uint64{3}, Status: pb.CeremonyStatus_Expired, Limit: 10}},
			`SELECT ` + columns + ` 
FROM trustyca.ceremony 
WHERE org_id = $1 AND (project_id IS NULL OR project_id = ANY($2)) AND status = ANY($3) AND expires_at <= Now() 
ORDER BY id DESC 
LIMIT $4 
OFFSET $5`,
		},
		{
			// a final status does not depend on the time
			query.ListCeremonies, []any{&query.ListCeremoniesRequest{AllOrgs: true, Status: pb.CeremonyStatus_Executed, Limit: 10}},
			`SELECT ` + columns + ` 
FROM trustyca.ceremony 
WHERE status = ANY($1) 
ORDER BY id DESC 
LIMIT $2 
OFFSET $3`,
		},
	})

	assert.ErrorIs(t, (&query.ListCeremoniesRequest{}).Validate(), query.ErrOrgScopeRequired)
	assert.NoError(t, (&query.ListCeremoniesRequest{AllOrgs: true}).Validate())
	assert.ErrorIs(t, (&query.GetCeremonyApprovalsRequest{}).Validate(), query.ErrOrgRequired)
	assert.ErrorIs(t, (&query.UpdateCeremonyStatusRequest{}).Validate(), query.ErrOrgRequired)
	assert.ErrorIs(t, (&query.ClaimCeremonyRequest{}).Validate(), query.ErrOrgRequired)
	assert.ErrorIs(t, (&query.CompleteCeremonyRequest{}).Validate(), query.ErrOrgRequired)

	waits := []pb.CeremonyStatus_Enum{pb.CeremonyStatus_Approved, pb.CeremonyStatus_Failed}
	waitsArg := pq.Int32Array{int32(pb.CeremonyStatus_Approved), int32(pb.CeremonyStatus_Failed)}

	// the arguments follow the placeholders: SET first, then WHERE
	assert.Equal(t,
		[]any{uint64(2), pq.Int64Array{7, 8}},
		(&query.GetCeremonyApprovalsRequest{OrgID: 2, CeremonyIDs: []uint64{7, 8}}).QueryParams().Args())
	all := &query.GetCeremonyApprovalsRequest{
		AllOrgs:     true,
		CeremonyIDs: []uint64{7, 8},
	}
	require.NoError(t, all.Validate())
	params := all.QueryParams()
	assert.Equal(t, []any{pq.Int64Array{7, 8}}, params.Args())
	sql, _ := query.GetCeremonyApprovals(params)
	assert.NotContains(t, sql, "WHERE org_id")
	assert.Contains(t, sql, "WHERE ceremony_id = ANY($1)")
	assert.Equal(t,
		[]any{pb.CeremonyStatus_Canceled, uint64(1), uint64(2), waitsArg},
		(&query.UpdateCeremonyStatusRequest{ID: 1, OrgID: 2, From: waits, Status: pb.CeremonyStatus_Canceled}).Args())
	assert.Equal(t,
		[]any{float64(90), uint64(1), uint64(2), waitsArg},
		(&query.ClaimCeremonyRequest{ID: 1, OrgID: 2, From: waits, Lease: 90 * time.Second}).Args())

	executed := &query.CompleteCeremonyRequest{
		ID:          1,
		OrgID:       2,
		Status:      pb.CeremonyStatus_Executed,
		RefID:       9,
		LockedUntil: lease,
		ExecutedBy:  "admin@example.com",
	}
	assert.Equal(t,
		[]any{pb.CeremonyStatus_Executed, xdb.NewID(9), "", "admin@example.com", uint64(1), uint64(2), lease, pb.CeremonyStatus_Executed},
		executed.QueryParams().Args())
	failed := &query.CompleteCeremonyRequest{
		ID:          1,
		OrgID:       2,
		Status:      pb.CeremonyStatus_Failed,
		Error:       "no key",
		ExecutedBy:  "admin@example.com",
		LockedUntil: lease,
	}
	assert.Equal(t,
		[]any{pb.CeremonyStatus_Failed, xdb.NewID(0), "no key", "admin@example.com", uint64(1), uint64(2), lease, pb.CeremonyStatus_Executed},
		failed.QueryParams().Args())
}
