package testutils

import (
	"context"
	"database/sql"
	"fmt"
	"maps"
	"slices"
	"strings"
	"sync"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
)

// viewPrefix starts the names of the views, whose rows are those of tables
const viewPrefix = "vw_"

// OrgDB is what CleanupOrg needs of a DB; db.Provider has it
type OrgDB interface {
	// DeleteOrg deletes an org with its projects, members and events
	DeleteOrg(ctx context.Context, id uint64) (map[string]int64, error)
	// ExecContext runs a statement
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
	// QueryContext runs a query
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// The rows that no method of the DB deletes, since the service keeps them
var (
	// deleteOrgCeremonies deletes the ceremonies of an org, and the decisions
	// about them with them
	deleteOrgCeremonies = "DELETE FROM " + schema.CeremonyTableInfo.SchemaName +
		" WHERE " + schema.Ceremony.OrgID.Name + " = $1"
	// deleteLastCrls deletes the records of the last imported CRLs of
	// upstream CAs, by their key identifiers
	deleteLastCrls = "DELETE FROM " + schema.LastCrlTableInfo.SchemaName +
		" WHERE " + schema.LastCrl.Ikid.Name + " = ANY($1)"
)

// CleanupOrg deletes an org of the test when the test ends, and fails the test
// when a table still has a row of it. Call it as soon as the org is
// registered: the cleanups that the test registers after it run before it, and
// delete what the test makes in the org with the methods of the DB (issuers,
// trust anchors, profiles, key providers, certificates).
//
// It deletes itself what the DB has no method for: the ceremonies of the org,
// and the last_crl records of the CAs that the test made with NewTestCA. That
// table has no org, so a record of another CA is neither deleted nor reported.
//
// Only rows of this org and of these CAs are read or deleted, so other
// processes can use the database meanwhile.
func CleanupOrg(t testing.TB, db OrgDB, orgID uint64) {
	t.Helper()
	t.Cleanup(func() {
		// the context of the test has ended
		ctx := context.Background()
		_, err := db.ExecContext(ctx, deleteOrgCeremonies, orgID)
		assert.NoError(t, err, "unable to delete the ceremonies of the org")
		if ikids := testCAKeys.of(t.Name()); len(ikids) > 0 {
			_, err = db.ExecContext(ctx, deleteLastCrls, pq.Array(ikids))
			assert.NoError(t, err, "unable to delete the last CRLs of the upstream CAs")
		}
		_, err = db.DeleteOrg(ctx, orgID)
		assert.NoError(t, err, "unable to delete the org")

		left, err := OrgRows(ctx, db, orgID)
		assert.NoError(t, err)
		assert.Empty(t, left, "the test left rows of org %d: register a cleanup that deletes them", orgID)
	})
}

// OrgRows returns the number of rows of the org by table, for the tables that
// have any: every table of the schema with an org_id, and the org itself
func OrgRows(ctx context.Context, db OrgDB, orgID uint64) (map[string]int64, error) {
	rows, err := db.QueryContext(ctx, orgRowsQuery(), orgID)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to count the rows of the org")
	}
	defer func() { _ = rows.Close() }()

	res := map[string]int64{}
	for rows.Next() {
		var (
			table string
			count int64
		)
		err = rows.Scan(&table, &count)
		if err != nil {
			return nil, errors.WithMessage(err, "unable to read the count of rows")
		}
		if count > 0 {
			res[table] = count
		}
	}
	return res, errors.WithStack(rows.Err())
}

// orgRowsQuery returns the one query of OrgRows. The tables come from the
// generated schema, so a new table with an org_id is counted too.
var orgRowsQuery = sync.OnceValue(func() string {
	count := func(table, column string) string {
		info := schema.TrustycadbTables[table]
		return fmt.Sprintf("SELECT '%s', count(*) FROM %s WHERE %s = $1", table, info.SchemaName, column)
	}
	selects := []string{count(schema.OrgTableInfo.Name, schema.Org.ID.Name)}
	for _, table := range slices.Sorted(maps.Keys(schema.TrustycadbTables)) {
		column := schema.Project.OrgID.Name
		if !strings.HasPrefix(table, viewPrefix) && slices.Contains(schema.TrustycadbTables[table].Columns, column) {
			selects = append(selects, count(table, column))
		}
	}
	return strings.Join(selects, "\nUNION ALL ")
})

// testCAKeys has the key identifiers of the CAs of NewTestCA
var testCAKeys = caKeys{byTest: map[string][]string{}}

// caKeys keeps the key identifiers of CAs by the name of the test that made
// them
type caKeys struct {
	lock   sync.Mutex
	byTest map[string][]string
}

// add records a CA of the test
func (k *caKeys) add(test string, ca *TestCA) {
	k.lock.Lock()
	defer k.lock.Unlock()
	k.byTest[test] = append(k.byTest[test], certutil.GetSubjectKeyID(ca.Cert))
}

// of returns the key identifiers of the CAs of a test and of its subtests
func (k *caKeys) of(test string) []string {
	k.lock.Lock()
	defer k.lock.Unlock()
	var res []string
	for name, ids := range k.byTest {
		if name == test || strings.HasPrefix(name, test+"/") {
			res = append(res, ids...)
		}
	}
	return res
}
