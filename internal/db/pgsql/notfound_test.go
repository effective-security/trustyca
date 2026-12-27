package pgsql_test

import (
	"context"
	"database/sql"
	stderrors "errors"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wordsOfNoRows is a failure of the DB whose text has the words of
// sql.ErrNoRows
const wordsOfNoRows = "pq: unexpected state: no rows in result set"

// The keys of the rows that rowReads asks for: no table has them
const (
	missingID    = 123
	missingOrg   = 1
	missingProj  = 2
	missingUser  = 3
	missingKey   = "missing"
	missingEmail = "Missing@Example.com"
)

// rowReads are the reads and the conditional writes of one row, each for a row
// that is not there, with what the provider says of it: the table and the key
// of the read
var rowReads = []struct {
	name    string
	message string
	read    func(ctx context.Context, p db.Provider) (any, error)
}{
	{"GetOrg", "record not found: org: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetOrg(ctx, missingID)
	}},
	{"FindOrg", "record not found: org: cp_missing", func(ctx context.Context, p db.Provider) (any, error) {
		return p.FindOrg(ctx, "cp_"+missingKey)
	}},
	{"UpdateOrg", "record not found: org: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.UpdateOrg(ctx, &query.UpdateOrgRequest{ID: missingID, Name: "x"})
	}},
	{"GetProject", "record not found: project: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetProject(ctx, missingID)
	}},
	{"FindProject", "record not found: project: 123/missing", func(ctx context.Context, p db.Provider) (any, error) {
		return p.FindProject(ctx, missingID, missingKey)
	}},
	{"UpdateProject", "record not found: project: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.UpdateProject(ctx, &query.UpdateProjectRequest{ID: missingID, Name: "x"})
	}},
	{"GetUser", "record not found: user: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetUser(ctx, missingID)
	}},
	{"GetUserByEmail", "record not found: user: missing@example.com", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetUserByEmail(ctx, missingEmail)
	}},
	{"UpdateUser", "record not found: user: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.UpdateUser(ctx, missingID, "name", true)
	}},
	{"GetLogin", "record not found: login: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetLogin(ctx, missingID)
	}},
	{"GetEvent", "record not found: event: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetEvent(ctx, missingID)
	}},
	{"GetInvite", "record not found: invite: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetInvite(ctx, missingID)
	}},
	{"GetInviteByOrgAndEmail", "record not found: invite: 1/2/missing@example.com", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetInviteByOrgAndEmail(ctx, missingOrg, missingProj, missingEmail)
	}},
	{"GetAPIKey", "record not found: apikey: 1/2", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetAPIKey(ctx, missingOrg, missingProj)
	}},
	{"UseAPIKey", "record not found: apikey: 1/2", func(ctx context.Context, p db.Provider) (any, error) {
		return p.UseAPIKey(ctx, missingOrg, missingProj)
	}},
	{"UpdateMemberRole", "record not found: membership: 1/2/3", func(ctx context.Context, p db.Provider) (any, error) {
		return p.UpdateMemberRole(ctx, &query.UpdateMemberRoleRequest{
			OrgID:     missingOrg,
			ProjectID: missingProj,
			UserID:    missingUser,
			Role:      pb.Role_Viewer,
		})
	}},
	{"GetIssuer", "record not found: issuer: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetIssuer(ctx, missingID)
	}},
	{"FindIssuer", "record not found: issuer: 1/2/missing", func(ctx context.Context, p db.Provider) (any, error) {
		return p.FindIssuer(ctx, missingOrg, missingProj, missingKey)
	}},
	{"GetIssuerBySKID", "record not found: issuer: missing", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetIssuerBySKID(ctx, missingKey)
	}},
	{"GetOrgIssuerBySKID", "record not found: issuer: missing", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetOrgIssuerBySKID(ctx, missingOrg, missingKey)
	}},
	{"ArchiveIssuer", "record not found: issuer: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.ArchiveIssuer(ctx, missingOrg, missingID)
	}},
	{"DeletePendingIssuer", "record not found: issuer: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.DeletePendingIssuer(ctx, missingOrg, missingID)
	}},
	{"UpdateIssuer", "record not found: issuer: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.UpdateIssuer(ctx, &query.UpdateIssuerRequest{
			ID:     missingID,
			OrgID:  missingOrg,
			Status: pb.IssuerStatus_Archived,
		})
	}},
	{"GetKeyProvider", "record not found: key_provider: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetKeyProvider(ctx, missingOrg, missingID)
	}},
	{"GetKeyProviderIssuer", "record not found: issuer: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetKeyProviderIssuer(ctx, missingOrg, missingID)
	}},
	{"GetRoot", "record not found: root_certificate: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetRoot(ctx, missingID)
	}},
	{"GetProfile", "record not found: certificate_profile: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetProfile(ctx, missingID)
	}},
	{"FindProfile", "record not found: certificate_profile: 1/2/missing", func(ctx context.Context, p db.Provider) (any, error) {
		return p.FindProfile(ctx, missingOrg, missingProj, missingKey)
	}},
	{"GetCertificate", "record not found: certificate: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetCertificate(ctx, missingID)
	}},
	{"GetCertificateBySha256", "record not found: certificate: missing", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetCertificateBySha256(ctx, missingKey)
	}},
	{"GetCertificateByIssuerSerial", "record not found: certificate: ikid/serial", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetCertificateByIssuerSerial(ctx, "ikid", "serial")
	}},
	{"UpdateCertificate", "record not found: certificate: 123", func(ctx context.Context, p db.Provider) (any, error) {
		label := "x"
		return p.UpdateCertificate(ctx, &query.UpdateCertificateRequest{
			ID:    missingID,
			OrgID: missingOrg,
			Label: &label,
		})
	}},
	{"GetRevoked by ID", "record not found: revoked: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetRevoked(ctx, &query.GetRevokedRequest{CertificateID: missingID})
	}},
	{"GetRevoked by serial", "record not found: revoked: ikid/serial", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetRevoked(ctx, &query.GetRevokedRequest{IKID: "ikid", SerialNumber: "serial"})
	}},
	{"GetCrl", "record not found: crl: missing", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetCrl(ctx, missingKey)
	}},
	{"GetPolicy", "record not found: ca_policy: 1/2", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetPolicy(ctx, missingOrg, missingProj)
	}},
	{"GetCeremony", "record not found: ceremony: 123", func(ctx context.Context, p db.Provider) (any, error) {
		return p.GetCeremony(ctx, missingID)
	}},
}

// failingProvider returns a provider over a DB whose statements all fail with
// the error, for the failures that the configured DB does not give
func failingProvider(t *testing.T, failure error) *pgsql.Provider {
	t.Helper()
	prov, err := xdb.New("postgres", testutils.FailingDB(t, failure), nil)
	require.NoError(t, err)
	p, err := pgsql.New(prov)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = p.Close()
	})
	return p
}

// TestNotFound_Db checks what the reads of one row return for a row that is
// not there, over the DB: the not-found error of the provider with the table
// and the key of the read
func TestNotFound_Db(t *testing.T) {
	t.Parallel()

	for _, tc := range rowReads {
		_, err := tc.read(t.Context(), provider)
		require.Error(t, err, tc.name)
		assert.EqualError(t, err, tc.message, tc.name)
		assert.True(t, db.IsNotFound(err), tc.name)
		var notFound *xdb.ErrorNotFound
		assert.True(t, errors.As(err, &notFound), tc.name)
		assert.True(t, stderrors.Is(err, sql.ErrNoRows), tc.name)
		assert.False(t, db.IsInvalidValue(err), tc.name)
		assert.False(t, db.IsCanceled(t.Context(), err), tc.name)
	}
}

// TestNotFound_Failure checks that a statement of a read of one row that
// fails is a failure, whatever its text says, and that its class is still read
// from what the provider returns: only sql.ErrNoRows itself is a row that is
// not there
func TestNotFound_Failure(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name     string
		err      error
		unique   bool
		invalid  bool
		canceled bool
	}{
		{name: "text with the words", err: errors.New(wordsOfNoRows)},
		{name: "same type and text", err: stderrors.New(sql.ErrNoRows.Error())},
		{name: "driver with the words", err: &pq.Error{Code: "XX000", Message: "no rows in result set"}},
		{name: "unique violation", err: &pq.Error{Code: "23505", Constraint: pgsql.UniqueIssuerLabel, Message: wordsOfNoRows}, unique: true},
		{name: "encoding", err: &pq.Error{Code: "22021", Message: wordsOfNoRows}, invalid: true},
		{name: "canceled", err: context.Canceled, canceled: true},
	} {
		p := failingProvider(t, tc.err)
		for _, read := range rowReads {
			what := tc.name + ", " + read.name
			_, err := read.read(t.Context(), p)
			require.Error(t, err, what)
			assert.True(t, stderrors.Is(err, tc.err), "%s: %v", what, err)
			assert.EqualError(t, err, tc.err.Error(), what)
			assert.False(t, db.IsNotFound(err), what)
			var notFound *xdb.ErrorNotFound
			assert.False(t, errors.As(err, &notFound), what)
			assert.Equal(t, tc.unique, db.IsUniqueViolation(err, pgsql.UniqueIssuerLabel), what)
			assert.Equal(t, tc.invalid, db.IsInvalidValue(err), what)
			assert.Equal(t, tc.canceled, db.IsCanceled(t.Context(), err), what)
		}
	}
}

// TestNotFound_Class checks that the classes of an error are read through
// db.NotFound, and that it makes none of them a row that is not there
func TestNotFound_Class(t *testing.T) {
	t.Parallel()

	const table = "org"
	ended, cancel := context.WithCancel(t.Context())
	cancel()

	unique := db.NotFound(&pq.Error{Code: "23505", Constraint: pgsql.UniqueProjectAlias}, table, 1)
	assert.True(t, db.IsUniqueViolation(unique, pgsql.UniqueProjectAlias))
	assert.False(t, db.IsUniqueViolation(unique, pgsql.UniqueIssuerLabel))
	assert.False(t, db.IsNotFound(unique))

	for name, err := range map[string]error{
		"marked":   db.InvalidValue(errors.New("invalid name")),
		"encoding": &pq.Error{Code: "22021"},
	} {
		invalid := db.NotFound(err, table, 1)
		assert.True(t, db.IsInvalidValue(invalid), name)
		assert.False(t, db.IsNotFound(invalid), name)
	}

	for name, err := range map[string]error{
		"canceled": context.Canceled,
		"deadline": context.DeadlineExceeded,
	} {
		canceled := db.NotFound(err, table, 1)
		assert.True(t, db.IsCanceled(t.Context(), canceled), name)
		assert.False(t, db.IsNotFound(canceled), name)
	}
	for name, err := range map[string]error{
		"statement canceled": &pq.Error{Code: "57014"},
		"transaction over":   sql.ErrTxDone,
	} {
		canceled := db.NotFound(err, table, 1)
		assert.False(t, db.IsCanceled(t.Context(), canceled), name)
		assert.True(t, db.IsCanceled(ended, canceled), name)
		assert.False(t, db.IsNotFound(canceled), name)
	}

	// the row that is not there has none of the other classes
	notFound := db.NotFound(sql.ErrNoRows, table, 1)
	assert.True(t, db.IsNotFound(notFound))
	assert.False(t, db.IsUniqueViolation(notFound, ""))
	assert.False(t, db.IsInvalidValue(notFound))
	assert.False(t, db.IsCanceled(ended, notFound))
}

// TestCeremonyState_Failure checks that a move of a ceremony whose statement
// fails with the type and the text of sql.ErrNoRows is a failure, and not a
// ceremony in another state: only sql.ErrNoRows itself is a condition that
// kept no row
func TestCeremonyState_Failure(t *testing.T) {
	t.Parallel()

	failure := stderrors.New(sql.ErrNoRows.Error())
	p := failingProvider(t, failure)
	from := []pb.CeremonyStatus_Enum{pb.CeremonyStatus_Pending}

	moves := map[string]func() (*model.Ceremony, error){
		"UpdateCeremonyStatus": func() (*model.Ceremony, error) {
			return p.UpdateCeremonyStatus(t.Context(), &query.UpdateCeremonyStatusRequest{
				ID:     missingID,
				OrgID:  missingOrg,
				From:   from,
				Status: pb.CeremonyStatus_Canceled,
			})
		},
		"ClaimCeremony": func() (*model.Ceremony, error) {
			return p.ClaimCeremony(t.Context(), &query.ClaimCeremonyRequest{
				ID:    missingID,
				OrgID: missingOrg,
				From:  from,
				Lease: time.Minute,
			})
		},
		"CompleteCeremony": func() (*model.Ceremony, error) {
			return p.CompleteCeremony(t.Context(), &query.CompleteCeremonyRequest{
				ID:          missingID,
				OrgID:       missingOrg,
				Status:      pb.CeremonyStatus_Executed,
				ExecutedBy:  "executor@example.com",
				LockedUntil: xdb.Now(),
			})
		},
		"DecideCeremony": func() (*model.Ceremony, error) {
			return p.DecideCeremony(t.Context(), &model.CeremonyApproval{
				OrgID:      xdb.NewID(missingOrg),
				CeremonyID: xdb.NewID(missingID),
				Principal:  "user/3",
				Decision:   pb.ApprovalDecision_Approved,
				Digest:     strings.Repeat("a", model.MaxLenForSha256),
			})
		},
	}
	for name, move := range moves {
		_, err := move()
		require.Error(t, err, name)
		assert.True(t, stderrors.Is(err, failure), "%s: %v", name, err)
		assert.False(t, stderrors.Is(err, db.ErrCeremonyState), "%s: %v", name, err)
	}
}

// statementProvider returns a provider over the DB of the tests whose
// statement with the text fails with the error and never reaches the DB; its
// other statements run, so that a method gets to that statement
func statementProvider(t *testing.T, statement string, failure error) *pgsql.Provider {
	t.Helper()
	connector, err := pq.NewConnector(provider.ConnectionString())
	require.NoError(t, err)
	prov, err := xdb.New(provider.Name(), testutils.FailingStatement(t, connector, statement, failure), nil)
	require.NoError(t, err)
	p, err := pgsql.New(prov)
	require.NoError(t, err)
	t.Cleanup(func() {
		_ = p.Close()
	})
	return p
}

// TestNotFound_Statement covers the reads of one row that a method runs in a
// transaction after other statements, which a DB whose statements all fail
// does not reach: the statement of the read fails, the ones before it run over
// the DB of the tests, and the transaction rolls back. As in
// TestNotFound_Failure, the failure is not a row that is not there.
func TestNotFound_Statement(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "TestNotFound_Statement")
	orgID := org.ID.UInt64()

	root := testutils.NewTestCA(t, "Statement Root", nil)
	ca := testutils.NewTestCA(t, "Statement L2", root)
	registerIssuer(t, newTestIssuer(org.ID, xdb.ID(0), "STATEMENT_L2", ca, pb.AuthorityType_Issuing, xdb.ID(0)))
	now := time.Now()
	crt := registerCertificate(t, ca.Issue(t, "statement.example.com", now.Add(-time.Minute), now.Add(time.Hour)), ca, org.ID, xdb.ID(0), "peer", nil)

	// a Pending issuer has no row yet for ActivateIssuer to find: the
	// statement fails before the DB says so
	pending := newTestIssuer(org.ID, xdb.ID(0), "STATEMENT_PENDING", testutils.NewTestCA(t, "Statement Pending", root), pb.AuthorityType_Issuing, xdb.ID(0))
	pending.ID = provider.NextID()

	upstreamCA := testutils.NewTestCA(t, "Statement Upstream", nil)
	upstream := upstreamRow(t, registerUpstream(t, org.ID, upstreamCA), upstreamCA)

	sqlOf := func(statement, _ string) string {
		return statement
	}
	for _, tc := range []struct {
		name      string
		statement string
		call      func(p *pgsql.Provider) (any, error)
	}{
		{"RevokeCertificate, the certificate", sqlOf(query.GetCertificateForUpdate()), func(p *pgsql.Provider) (any, error) {
			return p.RevokeCertificate(t.Context(), &query.RevokeCertificateRequest{CertificateID: missingID, OrgID: orgID})
		}},
		{"RevokeCertificate, the status", sqlOf(query.UpdateCertificateStatus()), func(p *pgsql.Provider) (any, error) {
			return p.RevokeCertificate(t.Context(), &query.RevokeCertificateRequest{CertificateID: crt.ID.UInt64(), OrgID: orgID})
		}},
		{"AcceptInvite", sqlOf(query.TakeInvite()), func(p *pgsql.Provider) (any, error) {
			return p.AcceptInvite(t.Context(), missingID, owner.ID.UInt64())
		}},
		{"ActivateIssuer", sqlOf(query.ActivateIssuer()), func(p *pgsql.Provider) (any, error) {
			return p.ActivateIssuer(t.Context(), pending)
		}},
		{"DeleteKeyProvider", sqlOf(query.DeleteKeyProvider()), func(p *pgsql.Provider) (any, error) {
			return p.DeleteKeyProvider(t.Context(), orgID, missingID)
		}},
		{"DeleteUpstreamIssuer, the row", sqlOf(query.GetUpstreamIssuer()), func(p *pgsql.Provider) (any, error) {
			return p.DeleteUpstreamIssuer(t.Context(), orgID, upstream.ID.UInt64())
		}},
		{"DeleteUpstreamIssuer, the delete", sqlOf(query.DeleteIssuerByStatus()), func(p *pgsql.Provider) (any, error) {
			return p.DeleteUpstreamIssuer(t.Context(), orgID, upstream.ID.UInt64())
		}},
		{"ImportCrl", sqlOf(query.GetUpstreamIssuer()), func(p *pgsql.Provider) (any, error) {
			return p.ImportCrl(t.Context(), newUpstreamCrl(upstream, 1, xdb.Now(), "crl"))
		}},
	} {
		for how, failure := range map[string]error{
			"text with the words": errors.New(wordsOfNoRows),
			"same type and text":  stderrors.New(sql.ErrNoRows.Error()),
		} {
			what := tc.name + ", " + how
			_, err := tc.call(statementProvider(t, tc.statement, failure))
			require.Error(t, err, what)
			assert.True(t, stderrors.Is(err, failure), "%s: %v", what, err)
			assert.False(t, db.IsNotFound(err), "%s: %v", what, err)
			var notFound *xdb.ErrorNotFound
			assert.False(t, errors.As(err, &notFound), what)
		}
	}

	// nothing was written: each transaction rolled back
	stored, err := provider.GetCertificate(ctx, crt.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.CertificateStatus_Active, stored.Status)
	_, err = provider.GetRevoked(ctx, &query.GetRevokedRequest{CertificateID: crt.ID.UInt64()})
	assert.True(t, db.IsNotFound(err), "%v", err)
	_, err = provider.GetIssuer(ctx, upstream.ID.UInt64())
	require.NoError(t, err)
}
