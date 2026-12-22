package query_test

import (
	"testing"

	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/stretchr/testify/assert"
)

func Test_UpstreamQuery(t *testing.T) {
	t.Parallel()

	check(t, []tcase{
		{
			// an org keeps the row it has: the conflict target is the
			// partial unique index of the upstream rows
			query.RegisterUpstreamIssuer, nil,
			`INSERT INTO trustyca.issuer 
( id, org_id, project_id, label, type, status, parent_id, skid, ikid, serial_number, subject, issuer, sha256, not_before, not_after, pem, chain_pem, root_pem, csr_pem, key_provider, key_id, key_protected, config, crl_number, crl_sign, created_at, updated_at 
) VALUES ( $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, Now(), Now() 
) 
ON CONFLICT (org_id, skid) WHERE status = 5 DO NOTHING 
RETURNING ` + schema.IssuerTableInfo.AllColumns(),
		},
		{
			query.GetOrgIssuerBySKID, nil,
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE org_id = $1 AND skid = $2`,
		},
		{
			query.GetUpstreamIssuer, nil,
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE id = $1 AND org_id = $2 AND status = 5`,
		},
		{
			query.GetNextUpstreamIssuer, nil,
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE skid = $1 AND id <> $2 AND status = 5 
ORDER BY id`,
		},
		{
			query.GetLastCrl, nil,
			`SELECT ` + schema.LastCrlTableInfo.AllColumns() + ` 
FROM trustyca.last_crl 
WHERE ikid = $1`,
		},
		{
			query.SetLastCrl, nil,
			`INSERT INTO trustyca.last_crl 
( ikid, crl_number, this_update, pem_sha256, created_at, updated_at 
) VALUES ( $1, $2, $3, $4, Now(), Now() 
) 
ON CONFLICT (ikid) DO UPDATE SET crl_number = EXCLUDED.crl_number, this_update = EXCLUDED.this_update, pem_sha256 = EXCLUDED.pem_sha256, updated_at = Now()`,
		},
	})

	assert.Equal(t,
		"SELECT pg_advisory_xact_lock(hashtextextended('trustyca.issuer.skid:' || $1, 0))",
		query.LockIssuerKey())
	assert.Equal(t,
		"SELECT COUNT(*) FILTER (WHERE status <> 5), COUNT(*) FILTER (WHERE status = 5),"+
			" COUNT(*) FILTER (WHERE status = 5 AND sha256 <> $2)"+
			" FROM trustyca.issuer WHERE skid = $1",
		query.GetIssuerKeyUse())
	assert.Equal(t,
		"SELECT COUNT(*) FROM trustyca.issuer WHERE org_id = $1 AND id <> $3 AND status = ANY($4)"+
			" AND (ikid = $2 OR POSITION($5::text IN chain_pem) > 0 OR POSITION($5::text IN root_pem) > 0)",
		query.CountIssuersUnder())
	// updated_at is kept, as for a published CRL, so issuer caches stay valid
	assert.Equal(t,
		"UPDATE trustyca.issuer SET crl_number = $1 WHERE skid = $2 AND status = 5",
		query.SetUpstreamCrlNumber())
	assert.Equal(t,
		"UPDATE trustyca.issuer i SET crl_number = c.crl_number FROM trustyca.crl c WHERE i.id = $1 AND c.ikid = i.skid",
		query.SyncUpstreamCrlNumber())
	assert.Equal(t,
		"UPDATE trustyca.crl SET issuer_id = $1, org_id = $2, project_id = $3 WHERE ikid = $4 AND issuer_id = $5",
		query.MoveCrl())
}
