package query

import (
	tschema "github.com/effective-security/xdb/schema"
	"github.com/effective-security/xdb/xsql"
)

// SQL expressions the builders write literally
const (
	exprNow         = "Now()"
	exprEmptyString = "''"
	exprNull        = "NULL"
	exprCount       = "COUNT(*)"
	// exprNextUpdatedAt is an updated_at that is greater than the one the row
	// has. Now() alone is not: it is the start of the transaction, so two
	// updates that commit in the reverse order of their start, or within one
	// millisecond, the precision of the column, would not raise it. Updates
	// use it for a row whose readers tell its versions by updated_at. It names
	// the column of the updated row, so it is for an UPDATE and not for an
	// ON CONFLICT clause, where the name is ambiguous.
	exprNextUpdatedAt = "GREATEST(Now(), updated_at + INTERVAL '1 millisecond')"
)

// BuildQueryFunc returns SQL query and name
type BuildQueryFunc func(args ...any) (string, string)

// GetRowByID returns SQL query,
// the first argument is the table info
func GetRowByID(args ...any) (string, string) {
	ti := args[0].(*tschema.TableInfo)
	key := "GetRowByID" + ti.Name
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return ti.Select().Where("id = $1")
	})
}

// GetRowByColumn returns SQL query,
// the first argument is the table info,
// the second argument is the column name
func GetRowByColumn(args ...any) (string, string) {
	ti := args[0].(*tschema.TableInfo)
	col := args[1].(string)
	key := "GetRowByColumn" + ti.Name + "_" + col
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return ti.Select().Where(col + " = $1")
	})
}

// DeleteRowByID returns SQL query,
// the first argument is the table info
func DeleteRowByID(args ...any) (string, string) {
	ti := args[0].(*tschema.TableInfo)
	key := "DeleteRowByID" + ti.Name
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return ti.DeleteFrom().Where("id = $1")
	})
}

// DeleteRowByOrgAndID returns SQL query to delete a row of a CA table by its
// org and ID: the first argument is the table info, the query arguments are
// the org ID and the row ID
func DeleteRowByOrgAndID(args ...any) (string, string) {
	ti := args[0].(*tschema.TableInfo)
	key := "DeleteRowByOrgAndID" + ti.Name
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return ti.DeleteFrom().Where(orgIDColumn + " = $1").Where("id = $2")
	})
}
