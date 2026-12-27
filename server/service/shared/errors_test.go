package shared_test

import (
	"context"
	"database/sql"
	"fmt"
	"net"
	"net/http"
	"strings"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/correlation"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xdb"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// TestCallError covers the class of every error, as it is, wrapped several
// times and joined with another one
func TestCallError(t *testing.T) {
	t.Parallel()

	const msg = "failed to list issuers"
	ended, cancel := context.WithCancel(t.Context())
	cancel()

	type answer struct {
		status int
		code   string
		rpc    codes.Code
	}
	server := answer{http.StatusInternalServerError, httperror.CodeUnexpected, codes.Internal}
	notFound := answer{http.StatusNotFound, httperror.CodeNotFound, codes.NotFound}
	invalid := answer{http.StatusBadRequest, httperror.CodeInvalidRequest, codes.InvalidArgument}
	timeout := answer{http.StatusRequestTimeout, httperror.CodeTimeout, codes.DeadlineExceeded}

	tcases := []struct {
		name string
		ctx  context.Context
		err  error
		exp  answer
	}{
		// the text decides nothing
		{name: "bad connection", err: errors.New("driver: bad connection"), exp: server},
		{name: "host not found", err: errors.New("dial tcp: lookup db.internal: server not found"), exp: server},
		{name: "404", err: errors.New("pq: could not read block 404"), exp: server},
		{name: "invalid", err: errors.New("pq: invalid memory alloc request size"), exp: server},
		{name: "timeout text", err: errors.New("pq: canceling statement due to lock timeout"), exp: server},
		{name: "no rows text", err: errors.New("no rows in result set"), exp: server},
		{name: "driver", err: &pq.Error{Code: "XX000", Message: "invalid page in block 404"}, exp: server},
		{name: "unique violation", err: &pq.Error{Code: "23505", Message: "duplicate key value"}, exp: server},
		{name: "org scope", err: db.ErrOrgScopeRequired, exp: server},

		{name: "no rows", err: sql.ErrNoRows, exp: notFound},
		{name: "not found", err: xdb.CheckNotFoundError(sql.ErrNoRows, "org", 1), exp: notFound},

		{name: "invalid value", err: db.InvalidValue(errors.New("name is required")), exp: invalid},
		{name: "encoding", err: &pq.Error{Code: "22021", Message: "invalid byte sequence for encoding"}, exp: invalid},

		{name: "canceled", err: context.Canceled, exp: timeout},
		{name: "deadline", err: context.DeadlineExceeded, exp: timeout},
		{name: "statement canceled", err: &pq.Error{Code: "57014", Message: "canceling statement due to user request"}, exp: timeout},
		{
			name: "canceled with a text of the DB",
			err:  fmt.Errorf("pq: invalid relation 404 not found: %w", context.Canceled),
			exp:  timeout,
		},
		{name: "request ended", ctx: ended, err: errors.New("driver: bad connection"), exp: timeout},
		{name: "request ended, not found", ctx: ended, err: sql.ErrNoRows, exp: notFound},
		{
			// the time limit of the dial is not the one of the request
			name: "dial timeout",
			err:  &net.OpError{Op: "dial", Net: "tcp", Err: context.DeadlineExceeded},
			exp:  server,
		},

		{
			name: "httperror",
			err:  httperror.NewGrpc(codes.PermissionDenied, "not found"),
			exp:  answer{http.StatusForbidden, httperror.CodeForbidden, codes.PermissionDenied},
		},
		{
			name: "httperror in an ended request",
			ctx:  ended,
			err:  httperror.FailedPrecondition("org is deleted").WithCause(sql.ErrNoRows),
			exp:  answer{http.StatusConflict, httperror.CodeConflict, codes.FailedPrecondition},
		},
		{
			name: "many",
			err:  httperror.NewMany(http.StatusTooManyRequests, httperror.CodeRateLimitExceeded, "slow down"),
			exp:  answer{http.StatusTooManyRequests, httperror.CodeRateLimitExceeded, codes.ResourceExhausted},
		},
		{
			name: "gRPC status",
			err:  status.Error(codes.Unavailable, "invalid"),
			exp:  answer{http.StatusServiceUnavailable, "unavailable", codes.Unavailable},
		},
	}
	for _, tc := range tcases {
		ctx := tc.ctx
		if ctx == nil {
			ctx = t.Context()
		}
		for how, err := range map[string]error{
			"as is":   tc.err,
			"wrapped": errors.WithStack(errors.WithMessage(fmt.Errorf("unable to read: %w", tc.err), "list")),
			"joined":  errors.Join(errors.New("rollback: 404 not found, invalid"), tc.err),
		} {
			name := tc.name + ", " + how
			res := shared.CallError(ctx, err, msg)
			var he *httperror.Error
			require.True(t, errors.As(res, &he), name)
			assert.Equal(t, tc.exp, answer{he.HTTPStatus, he.Code, status.Code(res)}, name)
			assert.Equal(t, msg, he.Message, "%s: the client gets the fixed text", name)
			assert.Equal(t, msg, status.Convert(res).Message(), name)
			assert.Equal(t, err, he.Cause(), "%s: the cause is kept for the log", name)
		}
	}
}

// TestCallError_Nil checks that no error has no answer, also for a caller that
// compares it with nil
func TestCallError_Nil(t *testing.T) {
	t.Parallel()
	assert.True(t, shared.CallError(t.Context(), nil, "request failed") == nil)
}

// TestCallError_Request checks that the answer has the ID of the request, and
// that the message is not a format
func TestCallError_Request(t *testing.T) {
	t.Parallel()
	ctx := correlation.WithID(t.Context())
	id := correlation.ID(ctx)
	require.NotEmpty(t, id)
	for _, err := range []error{
		errors.New("db failed"),
		sql.ErrNoRows,
		db.InvalidValue(errors.New("invalid name")),
		context.Canceled,
		httperror.NewGrpc(codes.PermissionDenied, "denied"),
	} {
		res := shared.CallError(ctx, err, "100%s")
		var he *httperror.Error
		require.True(t, errors.As(res, &he), "%v", err)
		assert.Equal(t, id, he.RequestID, "%v", err)
		assert.True(t, strings.HasSuffix(res.Error(), ": 100%s"), "%v", res)
	}
}
