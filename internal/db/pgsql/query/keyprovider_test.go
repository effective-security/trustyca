package query_test

import (
	"testing"

	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/require"
)

func Test_KeyProviderQuery(t *testing.T) {
	t.Parallel()

	cursor, err := query.ParseCursor(query.EncodeCursor(xdb.NewID(77)))
	require.NoError(t, err)
	check(t, []tcase{
		{
			query.RegisterKeyProvider, nil,
			`INSERT INTO trustyca.key_provider 
( id, org_id, name, description, cloud, status, types, config, external_id, credentials, verified_at, created_at, updated_at 
) VALUES ( $1, $2, $3, $4, $5, $6, $7, $8, $9, $10, $11, Now(), Now() 
) 
RETURNING ` + schema.KeyProviderTableInfo.AllColumns(),
		},
		{
			query.GetKeyProvider, nil,
			`SELECT ` + schema.KeyProviderTableInfo.AllColumns() + ` 
FROM trustyca.key_provider 
WHERE id = $1 AND org_id = $2`,
		},
		{
			query.GetOrgKeyProviders, nil,
			`SELECT ` + schema.KeyProviderTableInfo.AllColumns() + ` 
FROM trustyca.key_provider 
WHERE org_id = $1 
ORDER BY id`,
		},
		{
			query.GetKeyProviderIssuer, nil,
			`SELECT ` + schema.IssuerTableInfo.AllColumns() + ` 
FROM trustyca.issuer 
WHERE org_id = $1 AND key_provider_id = $2 AND status <> 4 
ORDER BY (status = 2) DESC, id DESC 
LIMIT $3`,
		},
		{
			query.ClearKeyProviderID, nil,
			`UPDATE trustyca.issuer 
SET key_provider_id=NULL 
WHERE org_id = $1 AND key_provider_id = $2 AND status = 4`,
		},
		{
			query.UpdateKeyProvider, nil,
			`UPDATE trustyca.key_provider 
SET config=$1, credentials=$2, status=$3, verified_at=Now(), role_check=0, checked_at=NULL, updated_at=GREATEST(Now(), updated_at + INTERVAL '1 millisecond') 
WHERE id = $4 AND org_id = $5 AND updated_at = $6 AND checked_at IS NOT DISTINCT FROM $7 
RETURNING ` + schema.KeyProviderTableInfo.AllColumns(),
		},
		{
			query.ListRoleKeyProviders, []any{&query.ListRoleKeyProvidersRequest{Limit: 10}},
			`SELECT ` + schema.KeyProviderTableInfo.AllColumns() + ` 
FROM trustyca.key_provider 
WHERE status = 2 AND config ->> 'role_arn' <> '' 
ORDER BY id DESC 
LIMIT $1 
OFFSET $2`,
		},
		{
			query.ListRoleKeyProviders, []any{&query.ListRoleKeyProvidersRequest{Limit: 10, Cursor: cursor}},
			`SELECT ` + schema.KeyProviderTableInfo.AllColumns() + ` 
FROM trustyca.key_provider 
WHERE status = 2 AND config ->> 'role_arn' <> '' AND id < $1 
ORDER BY id DESC 
LIMIT $2`,
		},
		{
			query.SetKeyProviderCheck, nil,
			`UPDATE trustyca.key_provider 
SET role_check=$1, checked_at=GREATEST(Now(), checked_at + INTERVAL '1 millisecond') 
WHERE id = $2 AND org_id = $3 AND updated_at = $4 AND checked_at IS NOT DISTINCT FROM $5`,
		},
		{
			query.DeleteKeyProvider, nil,
			`DELETE FROM trustyca.key_provider 
WHERE id = $1 AND org_id = $2 
RETURNING ` + schema.KeyProviderTableInfo.AllColumns(),
		},
	})
}
