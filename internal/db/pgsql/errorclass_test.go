package pgsql_test

import (
	"context"
	"net"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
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

	for _, tc := range []struct {
		name     string
		err      error
		invalid  bool
		canceled bool
	}{
		{name: "nil"},
		{name: "marked", err: marked, invalid: true},
		{name: "text", err: errors.New("pq: invalid byte sequence, canceling statement")},
		{name: "encoding", err: &pq.Error{Code: "22021"}, invalid: true},
		{name: "other code", err: &pq.Error{Code: "XX000", Message: "invalid page"}},
		{name: "query canceled", err: &pq.Error{Code: "57014"}, canceled: true},
		{name: "canceled", err: context.Canceled, canceled: true},
		{name: "deadline", err: context.DeadlineExceeded, canceled: true},
		{name: "dial timeout", err: &net.OpError{Op: "dial", Err: context.DeadlineExceeded}},
	} {
		for how, err := range map[string]error{
			"as is":   tc.err,
			"wrapped": errors.WithStack(errors.WithMessage(tc.err, "unable to write")),
			"joined":  errors.Join(errors.New("rollback failed"), tc.err),
		} {
			assert.Equal(t, tc.invalid, db.IsInvalidValue(err), "%s, %s", tc.name, how)
			assert.Equal(t, tc.canceled, db.IsCanceled(err), "%s, %s", tc.name, how)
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
	assert.True(t, db.IsCanceled(err), "%v", err)
	assert.False(t, xdb.IsNotFoundError(err))
}
