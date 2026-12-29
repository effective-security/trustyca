package query_test

import (
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_UpstreamQuery(t *testing.T) {
	t.Parallel()

	check(t, []tcase{
		{
			// an org keeps the row it has: the conflict target is the
			// partial unique index of the upstream rows
			query.RegisterUpstreamIssuer, nil,
			`INSERT INTO trustyca.issuer 
( id, org_id, project_id, label, type, status, parent_id, skid, spki_sha256, ikid, serial_number, subject, issuer, sha256, not_before, not_after, pem, chain_pem, root_pem, csr_pem, key_provider_id, key_provider, key_id, key_protected, config, crl_number, crl_sign, created_at, updated_at 
) VALUES ( $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, $12, $13, $14, $15, $16, $17, $18, $19, $20, $21, $22, $23, $24, $25, $26, $27, Now(), Now() 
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
ON CONFLICT (ikid) DO UPDATE SET crl_number = EXCLUDED.crl_number, this_update = EXCLUDED.this_update, pem_sha256 = EXCLUDED.pem_sha256, reported_number = 0, updated_at = Now()`,
		},
	})

	const notReported = "EXISTS (SELECT 1 FROM trustyca.last_crl l WHERE l.ikid = trustyca.crl.ikid AND l.reported_number < trustyca.crl.crl_number)"
	cursor, err := query.ParseCursor(query.EncodeCursor(xdb.NewID(5)))
	require.NoError(t, err)
	check(t, []tcase{
		{
			query.ListUnreportedCrls, []any{&query.ListUnreportedCrlsRequest{Limit: 10}},
			"SELECT id, ikid \nFROM trustyca.crl \nWHERE " + notReported + " \nORDER BY id DESC \nLIMIT $1 \nOFFSET $2",
		},
		{
			query.ListUnreportedCrls, []any{&query.ListUnreportedCrlsRequest{Limit: 10, Cursor: cursor}},
			"SELECT id, ikid \nFROM trustyca.crl \nWHERE " + notReported + " AND id < $1 \nORDER BY id DESC \nLIMIT $2",
		},
	})
	assert.Equal(t,
		"SELECT EXISTS (SELECT 1 FROM trustyca.crl WHERE ikid = $1 AND id = $2 AND crl_number = $3)",
		query.IsCurrentCrl())
	assert.Equal(t,
		"UPDATE trustyca.last_crl SET reported_number = $2, updated_at = Now() WHERE ikid = $1",
		query.SetCrlReported())

	assert.Equal(t,
		"SELECT pg_advisory_xact_lock(hashtextextended('trustyca.issuer.skid:' || $1, 0))",
		query.LockIssuerKey())
	assert.Equal(t,
		"SELECT pg_advisory_xact_lock(hashtextextended('trustyca.issuer.spki:' || $1, 0))",
		query.LockIssuerSpki())
	assert.Equal(t,
		"SELECT COUNT(*) FILTER (WHERE status <> 5), COUNT(*) FILTER (WHERE status = 5),"+
			" COUNT(*) FILTER (WHERE status = 5 AND sha256 <> $2)"+
			" FROM trustyca.issuer WHERE skid = $1 OR spki_sha256 = $3",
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

func Test_ListSignedIssuersQuery(t *testing.T) {
	t.Parallel()

	cursor, err := query.ParseCursor(query.EncodeCursor(xdb.NewID(5)))
	require.NoError(t, err)
	request := func(cursor query.Cursor) *query.ListSignedIssuersRequest {
		return &query.ListSignedIssuersRequest{
			Issuer:        "CN=L1",
			SerialNumbers: []string{"1", "2"},
			Statuses:      []pb.IssuerStatus_Enum{pb.IssuerStatus_Active, pb.IssuerStatus_External},
			CrlNumber:     7,
			Limit:         10,
			Cursor:        cursor,
		}
	}
	const cols = "id, org_id, project_id, label, status, serial_number, pem"
	const notReported = "NOT EXISTS (SELECT 1 FROM trustyca.revocation_report r WHERE r.issuer_id = trustyca.issuer.id AND r.crl_number >= $4)"
	check(t, []tcase{
		{
			query.ListSignedIssuers, []any{request(query.Cursor{})},
			"SELECT " + cols + " \nFROM trustyca.issuer \n" +
				"WHERE status = ANY($1) AND serial_number = ANY($2) AND issuer = $3 AND " + notReported + " \n" +
				"ORDER BY id DESC \nLIMIT $5 \nOFFSET $6",
		},
		{
			query.ListSignedIssuers, []any{request(cursor)},
			"SELECT " + cols + " \nFROM trustyca.issuer \n" +
				"WHERE status = ANY($1) AND serial_number = ANY($2) AND issuer = $3 AND " + notReported + " AND id < $5 \n" +
				"ORDER BY id DESC \nLIMIT $6",
		},
	})
	assert.Equal(t, []any{pq.Int32Array{2, 5}, pq.StringArray{"1", "2"}, "CN=L1", int64(7)}, request(cursor).QueryParams().Args()[:4])

	require.NoError(t, request(cursor).Validate())
	req := request(cursor)
	req.Issuer = ""
	assert.EqualError(t, req.Validate(), "issuer name is required")
	req = request(cursor)
	req.SerialNumbers = nil
	assert.EqualError(t, req.Validate(), "serial numbers are required")
	req = request(cursor)
	req.Statuses = nil
	assert.EqualError(t, req.Validate(), "issuer statuses are required")
}

func Test_SetRevocationReport(t *testing.T) {
	t.Parallel()

	assert.Equal(t,
		"INSERT INTO trustyca.revocation_report AS r (issuer_id, org_id, project_id, crl_number)"+
			" SELECT id, org_id, project_id, $2::bigint FROM trustyca.issuer WHERE id = $1 AND status = ANY($3)"+
			" ON CONFLICT (issuer_id) DO UPDATE SET crl_number = EXCLUDED.crl_number, updated_at = Now()"+
			" WHERE r.crl_number < EXCLUDED.crl_number",
		query.SetRevocationReport())

	req := func() *query.ReportRevokedIssuerRequest {
		return &query.ReportRevokedIssuerRequest{
			IssuerID: 1,
			Crl:      query.StoredCrl{ID: 3, Ikid: "k1", CrlNumber: 2},
			Statuses: []pb.IssuerStatus_Enum{pb.IssuerStatus_Active, pb.IssuerStatus_External},
		}
	}
	require.NoError(t, req().Validate())
	assert.Equal(t, pq.Int32Array{2, 5}, req().StatusesArg())
	r := req()
	r.IssuerID = 0
	assert.EqualError(t, r.Validate(), "issuer ID is required")
	r = req()
	r.Crl.CrlNumber = 0
	assert.EqualError(t, r.Validate(), "crl number is required")
	r = req()
	r.Crl.ID = 0
	assert.EqualError(t, r.Validate(), "crl ID is required")
	r = req()
	r.Crl.Ikid = ""
	assert.EqualError(t, r.Validate(), "crl ikid is required")
	r = req()
	r.Statuses = nil
	assert.EqualError(t, r.Validate(), "issuer statuses are required")
}
