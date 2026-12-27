package testutils

import (
	"context"
	"fmt"
	"io"
	"os"
	"sync"
	"testing"

	"github.com/effective-security/trustyca/internal/db/schema"
	xflake "github.com/effective-security/x/flake"
	"github.com/effective-security/xdb/pkg/flake"
	"github.com/lib/pq"
)

// exitFailed is the exit code of a run of tests that failed
const exitFailed = 1

// OrgGuard fails the run of the tests of a package that leaves an org, also
// when the test that made it did not call CleanupOrg, or a user or a login. It
// knows them by the IDs that this process generated, so the rows of other processes that use the
// database meanwhile are not counted.
type OrgGuard struct {
	// Output gets the report of Check; nil is the standard error
	Output io.Writer

	lock sync.Mutex
	ids  pq.Int64Array
}

// RunTests runs the tests of a package under an OrgGuard and returns the exit
// code. It is the TestMain of a package whose tests register an org in the
// configured DB; a TestMain that does more calls GuardOrgs and Check.
func RunTests(m *testing.M) int {
	guard := GuardOrgs()
	return guard.Check(m.Run())
}

// GuardOrgs returns a guard that knows every ID that the DBs of this process
// generate from now on. Call it before the first DB is opened: it replaces the
// default ID generators, which must not be replaced once they are used.
func GuardOrgs() *OrgGuard {
	g := new(OrgGuard)
	// the container opens the DB with the one, and tests with the other
	flake.DefaultIDGenerator = g.Record(flake.DefaultIDGenerator)
	xflake.DefaultIDGenerator = g.Record(xflake.DefaultIDGenerator)
	return g
}

// Record returns an ID generator whose IDs the guard knows
func (g *OrgGuard) Record(gen flake.IDGenerator) flake.IDGenerator {
	return &recordedIDs{
		IDGenerator: gen,
		guard:       g,
	}
}

// recordedIDs is an ID generator that tells a guard the IDs it generates
type recordedIDs struct {
	flake.IDGenerator
	guard *OrgGuard
}

// NextID generates the next ID
func (r *recordedIDs) NextID() uint64 {
	id := r.IDGenerator.NextID()
	r.guard.lock.Lock()
	defer r.guard.lock.Unlock()
	r.guard.ids = append(r.guard.ids, int64(id))
	return id
}

// known returns the IDs generated so far
func (g *OrgGuard) known() pq.Int64Array {
	g.lock.Lock()
	defer g.lock.Unlock()
	return append(pq.Int64Array(nil), g.ids...)
}

// Check returns the exit code of a run of tests: the one of the run, or a
// failure when the run left rows, which it reports. Call it when the DBs of the
// tests are closed, so that no event is written after it. A run that generated
// no ID does not need the DB.
func (g *OrgGuard) Check(code int) int {
	if len(g.known()) == 0 {
		return code
	}
	out := g.Output
	if out == nil {
		out = os.Stderr
	}
	left, err := g.left()
	switch {
	case err != nil:
		_, _ = fmt.Fprintf(out, "unable to check the rows that the tests left: %+v\n", err)
	case len(left) > 0:
		_, _ = fmt.Fprintf(out, "the tests left rows, by org (0 for the ones without an org) and table: %v\n"+
			"call testutils.CleanupOrg where the test registers the org, and delete the user it signs in\n", left)
	default:
		return code
	}
	return max(code, exitFailed)
}

func (g *OrgGuard) left() (map[uint64]map[string]int64, error) {
	db, err := openDB()
	if err != nil {
		return nil, err
	}
	defer func() { _ = db.Close() }()
	return g.Left(context.Background(), db)
}

// Left returns the number of rows that are left, by org and table: the ones of
// the orgs, and under the org 0 the events without an org and the last_crl
// records of the CAs of NewTestCA, and the users and the logins with the
// generated IDs.
func (g *OrgGuard) Left(ctx context.Context, db rowsDB) (map[uint64]map[string]int64, error) {
	return countRows(ctx, db, leftRowsQuery(), g.known(), pq.Array(testCAKeys.all()))
}

// leftRowsQuery returns the query of Left, for the generated IDs and the key
// identifiers of the CAs
var leftRowsQuery = sync.OnceValue(func() string {
	withoutOrg := func(table, where string) string {
		return fmt.Sprintf("SELECT 0, '%s', count(*) FROM %s WHERE %s HAVING count(*) > 0",
			table, schema.TrustycadbTables[table].SchemaName, where)
	}
	return orgRowsQuery() +
		unionAll + withoutOrg(schema.EventTableInfo.Name,
		schema.Event.OrgID.Name+" IS NULL AND "+schema.Event.ID.Name+" = ANY($1)") +
		unionAll + withoutOrg(schema.LastCrlTableInfo.Name, schema.LastCrl.Ikid.Name+" = ANY($2)") +
		unionAll + withoutOrg(schema.UserTableInfo.Name, schema.User.ID.Name+" = ANY($1)") +
		unionAll + withoutOrg(schema.LoginTableInfo.Name, schema.Login.ID.Name+" = ANY($1)")
})
