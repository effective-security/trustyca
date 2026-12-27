package query

import (
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xdb/xsql"
	"github.com/lib/pq"
)

// RegisterAPIKey inserts a new API key into the database
func RegisterAPIKey(args ...any) (string, string) {
	key := "RegisterAPIKey"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.APIKeyTableInfo.InsertInto().
			Returning(schema.APIKeyTableInfo.AllColumns())
		// set all columns to nil as placeholders
		q.NewRow().
			Set(schema.APIKey.ID.Name, nil).
			Set(schema.APIKey.OrgID.Name, nil).
			Set(schema.APIKey.ProjectID.Name, nil).
			Set(schema.APIKey.Key.Name, nil).
			Set(schema.APIKey.Secret.Name, nil).
			Set(schema.APIKey.Label.Name, nil).
			Set(schema.APIKey.Scopes.Name, nil).
			Set(schema.APIKey.Metadata.Name, nil).
			Set(schema.APIKey.Status.Name, nil).
			Set(schema.APIKey.ExpiresAt.Name, nil).
			SetExpr(schema.APIKey.CreatedAt.Name, exprNow)
		return q
	})
}

// ListAPIKeysRequest defines request to list API keys of an org, newest
// first: the keys are sorted by created_at DESC, id DESC and page by a cursor
// on that key (ParseTimeCursor, EncodeTimeCursor).
// Scopes limits the result to keys that hold all the listed scopes.
type ListAPIKeysRequest struct {
	OrgID     uint64
	ProjectID uint64
	Key       string
	Scopes    []string
	Status    pb.ItemStatus_Enum
	// Limit specifies maximum number of records to return
	Limit uint32
	// Cursor specifies the position of the page, zero for the first; decoded
	// by ParseTimeCursor
	Cursor Cursor
}

// QueryParams returns the query params builder
func (r *ListAPIKeysRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("ListAPIKeys")

	if r.OrgID != 0 {
		b.Set(schema.APIKey.OrgID.Position, r.OrgID)
	}
	if r.ProjectID != 0 {
		b.Set(schema.APIKey.ProjectID.Position, r.ProjectID)
	}
	if len(r.Scopes) > 0 {
		b.Set(schema.APIKey.Scopes.Position, pq.Array(r.Scopes))
	}
	if r.Key != "" {
		b.Set(schema.APIKey.Key.Position, r.Key)
	}
	if r.Status != pb.ItemStatus_Unknown {
		b.Set(schema.APIKey.Status.Position, r.Status)
	}
	setPage(b, r.Limit, r.Cursor)

	return b
}

// ListAPIKeys selects API keys from the database
func ListAPIKeys(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.APIKeyTableInfo.Select()

		if p.IsSet(schema.APIKey.OrgID.Position) {
			q.Where("org_id = ?", nil)
		}
		if p.IsSet(schema.APIKey.ProjectID.Position) {
			q.Where("project_id = ?", nil)
		}
		if p.IsSet(schema.APIKey.Scopes.Position) {
			// the key must hold all the requested scopes
			q.Where("scopes @> ?", nil)
		}
		if p.IsSet(schema.APIKey.Key.Position) {
			q.Where("key = ?", nil)
		}
		if p.IsSet(schema.APIKey.Status.Position) {
			q.Where("status = ?", nil)
		}
		pageBy(q, p, OrderDirectionDesc, schema.APIKey.CreatedAt.Name, schema.APIKey.ID.Name)
		return q
	})
}

// GetAPIKey returns API key by ID
func GetAPIKey(args ...any) (string, string) {
	const key = "GetAPIKey"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.APIKeyTableInfo.Select().
			Where("org_id = ?", nil).
			Where("id = ?", nil)
		return q
	})
}

// DeleteAPIKey returns SQL query to delete an API key of an org
func DeleteAPIKey(args ...any) (string, string) {
	const key = "DeleteAPIKey"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.APIKeyTableInfo.DeleteFrom().
			Where("org_id = ?", nil).
			Where("id = ?", nil)
	})
}

// The names of UseAPIKey: its key for the metrics, and the row that its
// statement locks with the columns it reads of it
const (
	useAPIKeyName      = "UseAPIKey"
	lockedAPIKey       = "locked"
	lockedAPIKeyID     = "locked_id"
	lockedAPIKeyExpiry = "locked_expires_at"
	// exprClock is the time of the clock when it is read, which goes on
	// while a statement waits; exprNow is the time at which the transaction
	// of the statement started
	exprClock = "clock_timestamp()"
)

// useAPIKey is the statement of UseAPIKey
var useAPIKey = "WITH " + lockedAPIKey + " AS MATERIALIZED (" +
	"SELECT " + schema.APIKey.ID.Name + " AS " + lockedAPIKeyID + ", " +
	schema.APIKey.ExpiresAt.Name + " AS " + lockedAPIKeyExpiry +
	" FROM " + schema.APIKeyTableInfo.SchemaName +
	" WHERE " + schema.APIKey.OrgID.Name + " = $1 AND " + schema.APIKey.ID.Name + " = $2 AND " +
	schema.APIKey.Status.Name + " = $3 FOR UPDATE) " +
	"UPDATE " + schema.APIKeyTableInfo.SchemaName +
	" SET " + schema.APIKey.UsedCount.Name + "=" + schema.APIKey.UsedCount.Name + "+1, " +
	schema.APIKey.UsedAt.Name + "=" + exprClock +
	" FROM " + lockedAPIKey +
	" WHERE " + schema.APIKey.OrgID.Name + " = $1 AND " + schema.APIKey.ID.Name + " = $2 AND " +
	schema.APIKey.ID.Name + " = " + lockedAPIKeyID +
	" AND (" + lockedAPIKeyExpiry + " IS NULL OR " + lockedAPIKeyExpiry + " > " + exprClock + ")" +
	" RETURNING " + schema.APIKeyTableInfo.AllColumns()

// UseAPIKey returns SQL query that counts a use of an API key of an org: it
// increments the used count and sets the used at time of the key that has the
// status of the third argument and has not expired, and of no other.
//
// The statement locks the row first (the CTE, FOR UPDATE) and then tests the
// expiry of the row it locked, by the clock at that moment (exprClock) and
// not by the time at which its transaction started: a use that waited for
// the row is not counted for a key that expired while it waited, whether the
// transaction it waited for changed the row, as another use does, or only
// held its lock. PostgreSQL tests a condition again after a wait only for a
// row that changed, so the expiry is a condition of the row that the CTE
// returns, which is locked by then and has the values that were committed
// last, whatever the plan is. The update then finds the row by its primary
// key.
func UseAPIKey(args ...any) (string, string) {
	return useAPIKey, useAPIKeyName
}
