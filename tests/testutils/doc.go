// Package testutils loads development test configuration and builds request, JSON and golden output assertions.
//
// Config paths resolve against the repository fixtures. JSON and JSONIndent
// are convenience helpers that intentionally swallow marshal errors;
// CompareJSON uses testing assertions.
//
// CreateURL, CreateURLs and CreateBindAddr return free ports, none twice in
// one process; another process may still bind one after the probe.
// ClosedAddr returns the address of a server that does not answer. On unix a
// connection to it is refused and no other socket can be bound to it until the
// test ends; on other systems it is a free port of CreateBindAddr.
//
// NewTestCA builds an in-memory CA with real ECDSA keys for the DB and CA
// tests; the certificates it issues carry the key identifiers the service
// relies on:
//
//	root := testutils.NewTestCA(t, "Test Root", nil)
//	ca := testutils.NewTestCA(t, "Test L2", root)
//	crt := ca.Issue(t, "peer.example.com", notBefore, notAfter)
//
// CleanupOrg deletes an org of a test over the configured DB when the test
// ends, and fails the test when a table still has a row of it. Every such test
// calls it where it registers the org, before it makes anything in it:
//
//	org, err := provider.RegisterOrg(ctx, &model.Org{Name: "Test"}, owner.ID.UInt64())
//	require.NoError(t, err)
//	testutils.CleanupOrg(t, provider, org.ID.UInt64())
//
// The cleanups registered after it run before it, and delete the issuers, the
// profiles and the other rows of the test. OrgRows counts the rows of an org.
//
// FailingDB returns a DB whose statements all fail with a given error, for a
// failure that the configured DB does not give on request; a provider over it
// runs the code of the provider up to the statement:
//
//	prov, err := xdb.New("postgres", testutils.FailingDB(t, failure), nil)
//	require.NoError(t, err)
//	p, err := pgsql.New(prov)
//
// FailingStatement returns a DB over the connector of another one, where only
// the statement with a given text fails, for a statement that a method runs
// after others:
//
//	connector, err := pq.NewConnector(provider.ConnectionString())
//	require.NoError(t, err)
//	sqlDB := testutils.FailingStatement(t, connector, statement, failure)
//
// RunTests is the TestMain of a package with such tests: it fails the run that
// leaves an org, also of a test that did not call CleanupOrg, or a user or a
// login:
//
//	func TestMain(m *testing.M) {
//		os.Exit(testutils.RunTests(m))
//	}
//
// A TestMain that does more calls GuardOrgs before it opens a DB, and
// OrgGuard.Check with the exit code when the DBs are closed.
//
// CheckGolden compares output a test suite captured with a golden file:
//
//	testutils.CheckGolden(t, "testdata/prints_TestRpc.txt", entries)
//
// and rewrites the file instead when GoldenUpdateEnv is set and the suite
// passed:
//
//	TRUSTYCA_UPDATE_GOLDEN=1 go test ./api/cli/command
package testutils
