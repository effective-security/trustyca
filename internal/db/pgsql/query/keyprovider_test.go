package query_test

import (
	"testing"

	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/db/schema"
)

func Test_KeyProviderQuery(t *testing.T) {
	t.Parallel()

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
SET config=$1, credentials=$2, status=$3, verified_at=Now(), updated_at=GREATEST(Now(), updated_at + INTERVAL '1 millisecond') 
WHERE id = $4 AND org_id = $5 AND updated_at = $6 
RETURNING ` + schema.KeyProviderTableInfo.AllColumns(),
		},
		{
			query.DeleteKeyProvider, nil,
			`DELETE FROM trustyca.key_provider 
WHERE id = $1 AND org_id = $2 
RETURNING ` + schema.KeyProviderTableInfo.AllColumns(),
		},
	})
}
