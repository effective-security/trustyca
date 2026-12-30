package query_test

import (
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/require"
)

func Test_IssuerQuery(t *testing.T) {
	t.Parallel()

	cursor, err := query.ParseCursor(query.EncodeCursor(xdb.NewID(5)))
	require.NoError(t, err)

	check(t, []tcase{
		{
			// the counts of the summary: the org, a project, the visible projects
			query.CountIssuers, []any{&query.CountIssuersRequest{OrgID: 1}},
			`SELECT status, COUNT(*) 
FROM trustyca.issuer 
WHERE org_id = $1 
GROUP BY status`,
		},
		{
			query.CountIssuers, []any{&query.CountIssuersRequest{OrgID: 1, ProjectID: 2, ProjectIDs: []uint64{3}}},
			`SELECT status, COUNT(*) 
FROM trustyca.issuer 
WHERE org_id = $1 AND project_id = $2 
GROUP BY status`,
		},
		{
			query.CountIssuers, []any{&query.CountIssuersRequest{OrgID: 1, ProjectIDs: []uint64{}}},
			`SELECT status, COUNT(*) 
FROM trustyca.issuer 
WHERE org_id = $1 AND (project_id IS NULL OR project_id = ANY($2)) 
GROUP BY status`,
		},
		{
			query.RegisterIssuer, nil,
			`INSERT INTO trustyca.issuer 
( id, org_id, project_id, label, type, status, parent_id, skid, spki_sha256, ikid, serial_number, subject, issuer, sha256, not_before, not_after, pem, chain_pem, root_pem, csr_pem, key_provider_id, key_provider, key_id, key_protected, config, crl_number, crl_sign, ca_profile, created_at, updated_at 
) VALUES ( $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, $28, Now(), Now() 
) 
RETURNING ` + schema.IssuerTableInfo.AllColumns(),
		},
		{
			query.UpdateIssuer, []any{&query.UpdateIssuerRequest{ID: 1, Status: pb.IssuerStatus_Archived}},
			`UPDATE trustyca.issuer 
SET status=$1, updated_at=GREATEST(Now(), updated_at + INTERVAL '1 millisecond') 
WHERE id = $2 AND org_id = $3 
RETURNING ` + schema.IssuerTableInfo.AllColumns(),
		},
		{
			// Destroyed clears the protected key
			query.UpdateIssuer, []any{&query.UpdateIssuerRequest{ID: 1, Status: pb.IssuerStatus_Destroyed, Config: []byte(`{}`)}},
			`UPDATE trustyca.issuer 
SET status=$1, key_protected=NULL, config=$2, updated_at=GREATEST(Now(), updated_at + INTERVAL '1 millisecond') 
WHERE id = $3 AND org_id = $4 
RETURNING ` + schema.IssuerTableInfo.AllColumns(),
		},
		{
			// the status the change was checked with is a condition
			query.UpdateIssuer, []any{&query.UpdateIssuerRequest{ID: 1, Status: pb.IssuerStatus_Destroyed, FromStatus: pb.IssuerStatus_Archived}},
			`UPDATE trustyca.issuer 
SET status=$1, key_protected=NULL, updated_at=GREATEST(Now(), updated_at + INTERVAL '1 millisecond') 
WHERE id = $2 AND org_id = $3 AND status = $4 
RETURNING ` + schema.IssuerTableInfo.AllColumns(),
		},
		{
			query.UpdateIssuer, []any{&query.UpdateIssuerRequest{ID: 1, Config: []byte(`{}`)}},
			`UPDATE trustyca.issuer 
SET config=$1, updated_at=GREATEST(Now(), updated_at + INTERVAL '1 millisecond') 
WHERE id = $2 AND org_id = $3 
RETURNING ` + schema.IssuerTableInfo.AllColumns(),
		},
		{
			query.ActivateIssuer, nil,
			`UPDATE trustyca.issuer 
SET skid=$1, spki_sha256=$2, ikid=$3, serial_number=$4, subject=$5, issuer=$6, sha256=$7, not_before=$8, not_after=$9, pem=$10, chain_pem=$11, root_pem=$12, crl_sign=$13, csr_pem='', status=$14, updated_at=GREATEST(Now(), updated_at + INTERVAL '1 millisecond') 
WHERE id = $15 AND status = $16 AND org_id = $17 
RETURNING ` + schema.IssuerTableInfo.AllColumns(),
		},
		{
			// only an issuer with the status is deleted: a Pending one, or
			// the row of an upstream CA
			query.DeleteIssuerByStatus, nil,
			`DELETE FROM trustyca.issuer 
WHERE id = $1 AND status = $2 AND org_id = $3 
RETURNING ` + schema.IssuerTableInfo.AllColumns(),
		},
		{
			// the number only grows for the issuer whose SKID is the CRL's IKID;
			// updated_at is kept so issuer caches stay valid
			query.SetIssuerCrlNumber, nil,
			`UPDATE trustyca.issuer 
SET crl_number=$1 
WHERE id = $2 AND skid = $3 AND crl_number < $4 
RETURNING ` + schema.IssuerTableInfo.AllColumns(),
		},
		{
			query.FindIssuer, []any{&query.FindIssuerRequest{OrgID: 1, ProjectID: 2, Label: "l2"}},
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE org_id = $1 AND project_id = $2 AND label = $3 
ORDER BY (status = 2) DESC, (status = 1) DESC, id DESC 
LIMIT 1`,
		},
		{
			// org scope
			query.FindIssuer, []any{&query.FindIssuerRequest{OrgID: 1, Label: "l2"}},
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE org_id = $1 AND project_id IS NULL AND label = $2 
ORDER BY (status = 2) DESC, (status = 1) DESC, id DESC 
LIMIT 1`,
		},
		{
			// the issuers that hold a label
			query.GetLabelIssuers, []any{&query.GetLabelIssuersRequest{OrgID: 1, ProjectID: 2, Label: "l2"}},
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE org_id = $1 AND project_id = $2 AND label = $3 AND status IN (2, 1) 
ORDER BY (status = 2) DESC`,
		},
		{
			query.GetLabelIssuers, []any{&query.GetLabelIssuersRequest{OrgID: 1, Label: "l2"}},
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE org_id = $1 AND project_id IS NULL AND label = $2 AND status IN (2, 1) 
ORDER BY (status = 2) DESC`,
		},
		{
			// the issuers of a responder profile of a project
			query.ListResponderIssuers, []any{&query.ListResponderIssuersRequest{OrgID: 1, ProjectID: 2, Profile: "ocsp", Cursor: cursor}},
			`SELECT id, label, config 
FROM trustyca.issuer 
WHERE org_id = $1 AND project_id = $2 AND config ->> 'DelegatedOcspProfile' = $3 AND status NOT IN (4, 5) AND id < $4 
ORDER BY id DESC 
LIMIT $5`,
		},
		{
			// of the org: a project with a profile of the label has its own
			query.ListResponderIssuers, []any{&query.ListResponderIssuersRequest{OrgID: 1, Profile: "ocsp"}},
			`SELECT id, label, config 
FROM trustyca.issuer 
WHERE org_id = $1 AND config ->> 'DelegatedOcspProfile' = $2 AND status NOT IN (4, 5) AND NOT EXISTS (SELECT 1 FROM trustyca.certificate_profile WHERE trustyca.certificate_profile.org_id = trustyca.issuer.org_id AND trustyca.certificate_profile.project_id = trustyca.issuer.project_id AND trustyca.certificate_profile.label = trustyca.issuer.config ->> 'DelegatedOcspProfile') 
ORDER BY id DESC 
LIMIT $3 
OFFSET $4`,
		},
		{
			// the status is part of the condition
			query.SetIssuerStatus, nil,
			`UPDATE trustyca.issuer 
SET status=$1, updated_at=GREATEST(Now(), updated_at + INTERVAL '1 millisecond') 
WHERE id = $2 AND status = $3 AND org_id = $4 
RETURNING ` + schema.IssuerTableInfo.AllColumns(),
		},
		{
			// the issuer with the key first, else the oldest upstream row
			query.GetIssuerBySKID, nil,
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE skid = $1 
ORDER BY (status = 5), id`,
		},
		{
			// every org, for the service's own tasks
			query.ListIssuers, []any{&query.ListIssuersRequest{AllOrgs: true, Status: pb.IssuerStatus_Active, Limit: 10}},
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE status = $1 
ORDER BY id DESC 
LIMIT $2 
OFFSET $3`,
		},
		{
			query.ListIssuers, []any{&query.ListIssuersRequest{OrgID: 1, ProjectID: 2, ParentID: 3, Type: pb.AuthorityType_Issuing, Limit: 10}},
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE org_id = $1 AND project_id = $2 AND parent_id = $3 AND type = $4 
ORDER BY id DESC 
LIMIT $5 
OFFSET $6`,
		},
		{
			// the issuers with a label in every org, for the admin
			query.ListIssuers, []any{&query.ListIssuersRequest{AllOrgs: true, Label: "issuing", Limit: 10}},
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE label = $1 
ORDER BY id DESC 
LIMIT $2 
OFFSET $3`,
		},
		{
			// the rows of project scope of an org, cursor page
			query.ListIssuers, []any{&query.ListIssuersRequest{OrgID: 1, Scope: pb.Scope_Project, Status: pb.IssuerStatus_Active, Limit: 10, Cursor: cursor}},
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE org_id = $1 AND project_id IS NOT NULL AND status = $2 AND id < $3 
ORDER BY id DESC 
LIMIT $4`,
		},
		{
			// the org-wide rows and the rows of the caller's projects, none here
			query.ListIssuers, []any{&query.ListIssuersRequest{OrgID: 1, ProjectIDs: []uint64{}, Status: pb.IssuerStatus_Active, Limit: 10, Cursor: cursor}},
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE org_id = $1 AND (project_id IS NULL OR project_id = ANY($2)) AND status = $3 AND id < $4 
ORDER BY id DESC 
LIMIT $5`,
		},
		{
			// the issuers of a page of certificates: by ID, and by the key
			// identifier the certificates carry
			query.ListIssuers, []any{&query.ListIssuersRequest{OrgID: 1, IDs: []uint64{4, 5}, IKIDs: []string{"k1", "k2"}, Limit: 10}},
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE org_id = $1 AND id = ANY($2) AND skid = ANY($3) 
ORDER BY id DESC 
LIMIT $4 
OFFSET $5`,
		},
		{
			// an exact project takes precedence over the visible projects
			query.ListIssuers, []any{&query.ListIssuersRequest{OrgID: 1, ProjectID: 2, ProjectIDs: []uint64{3}, Limit: 10}},
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE org_id = $1 AND project_id = $2 
ORDER BY id DESC 
LIMIT $3 
OFFSET $4`,
		},
		{
			// the first cursor page has no cursor predicate
			query.ListIssuers, []any{&query.ListIssuersRequest{OrgID: 1, Scope: pb.Scope_Org, Limit: 10}},
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE org_id = $1 AND project_id IS NULL 
ORDER BY id DESC 
LIMIT $2 
OFFSET $3`,
		},
	})
}
