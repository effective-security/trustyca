package pgsql_test

import (
	"context"
	"database/sql"
	"database/sql/driver"
	stderrors "errors"
	"net"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestErrorClass(t *testing.T) {
	t.Parallel()

	assert.NoError(t, db.InvalidValue(nil))
	marked := db.InvalidValue(errors.New("invalid name"))
	assert.EqualError(t, marked, "invalid name")

	ended, cancel := context.WithCancel(t.Context())
	cancel()

	for _, tc := range []struct {
		name    string
		err     error
		invalid bool
		// canceled is the class while the context of the call lives, and
		// ended the one after it was canceled
		canceled bool
		ended    bool
	}{
		{name: "nil"},
		{name: "marked", err: marked, invalid: true},
		{name: "text", err: errors.New("pq: invalid byte sequence, canceling statement")},
		{name: "encoding", err: &pq.Error{Code: "22021"}, invalid: true},
		{name: "other code", err: &pq.Error{Code: "XX000", Message: "invalid page"}},
		{name: "query canceled", err: &pq.Error{Code: "57014"}, ended: true},
		{name: "canceled", err: context.Canceled, canceled: true, ended: true},
		{name: "deadline", err: context.DeadlineExceeded, canceled: true, ended: true},
		{name: "transaction over", err: sql.ErrTxDone, ended: true},
		// another error with the type and the text of one that says so
		{name: "text of canceled", err: stderrors.New(context.Canceled.Error())},
		{name: "text of transaction over", err: stderrors.New(sql.ErrTxDone.Error())},
		{name: "bad connection", err: driver.ErrBadConn},
		{name: "dial timeout", err: &net.OpError{Op: "dial", Err: context.DeadlineExceeded}},
		{name: "dial canceled", err: &net.OpError{Op: "dial", Err: context.Canceled}, ended: true},
	} {
		for how, err := range map[string]error{
			"as is":   tc.err,
			"wrapped": errors.WithStack(errors.WithMessage(tc.err, "unable to write")),
			"joined":  errors.Join(errors.New("rollback failed"), tc.err),
		} {
			assert.Equal(t, tc.invalid, db.IsInvalidValue(err), "%s, %s", tc.name, how)
			assert.Equal(t, tc.canceled, db.IsCanceled(t.Context(), err), "%s, %s", tc.name, how)
			assert.Equal(t, tc.ended, db.IsCanceled(ended, err), "%s, %s, ended", tc.name, how)
		}
	}
}

// TestErrorClass_Db covers the errors of the DB itself: a value the model
// refuses, a text the encoding does not have, and a call whose context ended.
// None of them stores a row.
func TestErrorClass_Db(t *testing.T) {
	t.Parallel()
	ctx := t.Context()

	_, err := provider.RegisterOrg(ctx, &model.Org{Status: pb.ItemStatus_Active}, 1)
	require.Error(t, err)
	assert.True(t, db.IsInvalidValue(err), "%v", err)
	_, err = provider.RegisterProject(ctx, &model.Project{Name: "x"})
	require.Error(t, err)
	assert.True(t, db.IsInvalidValue(err), "%v", err)
	_, err = provider.RevokeCertificate(ctx, &query.RevokeCertificateRequest{
		CertificateID: 1,
		OrgID:         1,
		ReasonText:    string(make([]byte, 4096)),
	})
	require.Error(t, err)
	assert.True(t, db.IsInvalidValue(err), "%v", err)

	_, err = provider.FindProject(ctx, 1, "nul\x00")
	require.Error(t, err)
	assert.True(t, db.IsInvalidValue(err), "%v", err)

	// a request that names no scope is the fault of the service
	_, err = provider.ListIssuers(ctx, &query.ListIssuersRequest{})
	require.ErrorIs(t, err, db.ErrOrgScopeRequired)
	assert.False(t, db.IsInvalidValue(err))

	ended, cancel := context.WithCancel(ctx)
	cancel()
	_, err = provider.GetOrg(ended, 1)
	require.Error(t, err)
	assert.True(t, db.IsCanceled(ended, err), "%v", err)
	assert.False(t, db.IsNotFound(err))
}

// TestIsCanceled_Db covers a statement that the DB canceled while it ran: it
// has one SQLSTATE for the call whose context ended and for the time limit of
// the DB, which is a failure of the server
func TestIsCanceled_Db(t *testing.T) {
	t.Parallel()
	const slow = "SELECT pg_sleep(30)"

	tx, err := provider.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	defer func() { _ = tx.Tx().Rollback() }()
	_, err = tx.ExecContext(t.Context(), "SET LOCAL statement_timeout = 20")
	require.NoError(t, err)
	_, err = tx.ExecContext(t.Context(), slow)
	var pqErr *pq.Error
	require.ErrorAs(t, err, &pqErr)
	require.EqualValues(t, "57014", pqErr.Code)
	assert.False(t, db.IsCanceled(t.Context(), err), "the time limit of the DB: %v", err)

	short, cancel := context.WithTimeout(t.Context(), 100*time.Millisecond)
	defer cancel()
	_, err = provider.ExecContext(short, slow)
	require.Error(t, err)
	assert.True(t, db.IsCanceled(short, err), "%v", err)
}

// TestInvalidValue_Composed checks that only a row with a value of the caller
// is refused as one: a row that the service composed, or whose values it
// checked before, is a defect of the server
func TestInvalidValue_Composed(t *testing.T) {
	_, org := setupOwnerAndOrg(t, "TestInvalidValue_Composed")
	ctx := t.Context()

	refused := func(err error, invalid bool, what string) {
		t.Helper()
		require.Error(t, err, what)
		assert.Equal(t, invalid, db.IsInvalidValue(err), "%s: %v", what, err)
	}

	// of the caller: the name of a key provider, and what an uploaded
	// certificate or its chain says of itself
	_, err := provider.RegisterKeyProvider(ctx, newTestKeyProvider(t, org.ID, "no spaces"))
	refused(err, true, "key provider")
	long := strings.Repeat("x", 4096)
	ca := testutils.NewTestCA(t, "Composed CA", nil)
	issuer := newTestIssuer(org.ID, xdb.ID(0), "composed", ca, pb.AuthorityType_Issuing, xdb.ID(0))
	issuer.ID = provider.NextID()
	issuer.Issuer = long
	_, err = provider.ActivateIssuer(ctx, issuer)
	refused(err, true, "certificate of an issuer")
	upstream := newTestIssuer(org.ID, xdb.ID(0), "composed", ca, pb.AuthorityType_Root, xdb.ID(0))
	upstream.Status = pb.IssuerStatus_External
	upstream.KeyProvider, upstream.KeyID = "", ""
	upstream.Subject = long
	_, err = provider.RegisterUpstreamIssuers(ctx, []*model.Issuer{upstream})
	refused(err, true, "certificate of an upstream CA")

	// of the service
	_, err = provider.RegisterCertificate(ctx, &model.Certificate{OrgID: org.ID}, nil)
	refused(err, false, "certificate")
	_, _, err = provider.LoginUser(ctx, &model.Login{})
	refused(err, false, "login")
	stored := registerKeyProvider(t, newTestKeyProvider(t, org.ID, "composed"))
	none := verified(stored, 0)
	none.Config, none.Credentials = nil, ""
	_, err = provider.UpdateKeyProvider(ctx, none)
	refused(err, false, "credentials of a key provider")
	row := upstreamRow(t, registerUpstream(t, org.ID, ca), ca)
	_, err = provider.ImportCrl(ctx, newUpstreamCrl(row, 0, xdb.Now(), "crl"))
	refused(err, false, "CRL of an upstream CA")
}
