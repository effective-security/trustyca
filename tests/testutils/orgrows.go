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
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
)

const (
	// viewPrefix starts the names of the views, whose rows are those of tables
	viewPrefix = "vw_"
	unionAll   = "\nUNION ALL "
)

// rowsDB is a DB that is only read
type rowsDB interface {
	// QueryContext runs a query
	QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error)
}

// OrgDB is what CleanupOrg needs of a DB; db.Provider has it
type OrgDB interface {
	rowsDB
	// DeleteOrg deletes an org with its projects, members and events
	DeleteOrg(ctx context.Context, id uint64) (map[string]int64, error)
	// ExecContext runs a statement
	ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error)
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
// and the last_crl records of the CAs that the test and its subtests made with
// NewTestCA. The record of a CA that a parent of the test made is deleted when
// the parent ends, since another subtest can need it. That table has no org, so
// a record of another CA is neither deleted nor reported.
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
		if ikids := testCAKeys.endOrg(t.Name()); len(ikids) > 0 {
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
	res, err := countRows(ctx, db, orgRowsQuery(), pq.Int64Array{int64(orgID)})
	return res[orgID], err
}

// countRows runs a query that returns an org, a table and a number of rows, and
// returns the numbers by org and table
func countRows(ctx context.Context, db rowsDB, query string, args ...any) (map[uint64]map[string]int64, error) {
	rows, err := db.QueryContext(ctx, query, args...)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to count the rows of the orgs")
	}
	defer func() { _ = rows.Close() }()

	res := map[uint64]map[string]int64{}
	for rows.Next() {
		var (
			orgID uint64
			table string
			count int64
		)
		err = rows.Scan(&orgID, &table, &count)
		if err != nil {
			return nil, errors.WithMessage(err, "unable to read the count of rows")
		}
		if res[orgID] == nil {
			res[orgID] = map[string]int64{}
		}
		res[orgID][table] = count
	}
	return res, errors.WithStack(rows.Err())
}

// orgRowsQuery returns the one query for the rows of the orgs whose IDs are its
// argument. The tables come from the generated schema, so a new table with an
// org_id is counted too.
var orgRowsQuery = sync.OnceValue(func() string {
	count := func(table, column string) string {
		info := schema.TrustycadbTables[table]
		return fmt.Sprintf("SELECT %[1]s, '%[2]s', count(*) FROM %[3]s WHERE %[1]s = ANY($1) GROUP BY %[1]s",
			column, table, info.SchemaName)
	}
	selects := []string{count(schema.OrgTableInfo.Name, schema.Org.ID.Name)}
	tables, _ := tablesByOrg()
	for _, table := range tables {
		selects = append(selects, count(table, schema.Project.OrgID.Name))
	}
	return strings.Join(selects, unionAll)
})

// tablesByOrg returns the tables of the generated schema that have an org_id,
// and the ones that do not, without the views
func tablesByOrg() (with, without []string) {
	for _, table := range slices.Sorted(maps.Keys(schema.TrustycadbTables)) {
		switch {
		case strings.HasPrefix(table, viewPrefix):
		case slices.Contains(schema.TrustycadbTables[table].Columns, schema.Project.OrgID.Name):
			with = append(with, table)
		default:
			without = append(without, table)
		}
	}
	return with, without
}

// openDB opens the configured DB of the tests; the caller closes it
func openDB() (*sql.DB, error) {
	cfg, err := LoadConfig("UNIT_TEST")
	if err != nil {
		return nil, errors.WithMessage(err, "unable to load the configuration")
	}
	db, _, _, err := xdb.Open(cfg.SQL.DataSource, "")
	return db, err
}

// testCAKeys has the key identifiers of the CAs of NewTestCA
var testCAKeys = caKeys{
	byTest: map[string][]string{},
	left:   map[string]struct{}{},
}

// caKeys keeps the key identifiers of CAs by the name of the test that made
// them
type caKeys struct {
	lock   sync.Mutex
	byTest map[string][]string
	// left has the ones that the test which made them has to delete: a
	// subtest with an org has ended, and can have imported a CRL of them
	left map[string]struct{}
}

// add records a CA of the test, and deletes its last_crl record when the test
// ends if a subtest can have left one
func (k *caKeys) add(t testing.TB, ca *TestCA) {
	ikid := certutil.GetSubjectKeyID(ca.Cert)
	k.lock.Lock()
	k.byTest[t.Name()] = append(k.byTest[t.Name()], ikid)
	k.lock.Unlock()

	t.Cleanup(func() {
		if !k.takeLeft(ikid) {
			return
		}
		// the DB of the subtest can be closed
		db, err := openDB()
		if !assert.NoError(t, err) {
			return
		}
		defer func() { _ = db.Close() }()
		_, err = db.ExecContext(context.Background(), deleteLastCrls, pq.Array([]string{ikid}))
		assert.NoError(t, err, "unable to delete the last CRL of the upstream CA")
	})
}

// endOrg returns the key identifiers of the CAs of a test with an org and of
// its subtests, and marks the ones of its parents as left
func (k *caKeys) endOrg(test string) []string {
	k.lock.Lock()
	defer k.lock.Unlock()
	var res []string
	for name, ikids := range k.byTest {
		switch {
		case name == test || strings.HasPrefix(name, test+"/"):
			res = append(res, ikids...)
		case strings.HasPrefix(test, name+"/"):
			for _, ikid := range ikids {
				k.left[ikid] = struct{}{}
			}
		}
	}
	return res
}

// takeLeft returns whether the key identifier was marked as left, once
func (k *caKeys) takeLeft(ikid string) bool {
	k.lock.Lock()
	defer k.lock.Unlock()
	_, ok := k.left[ikid]
	delete(k.left, ikid)
	return ok
}

// all returns the key identifiers of the CAs of every test
func (k *caKeys) all() []string {
	k.lock.Lock()
	defer k.lock.Unlock()
	return slices.Concat(slices.Collect(maps.Values(k.byTest))...)
}
