package shared

import (
	"net/http"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestForwardedError(t *testing.T) {
	t.Parallel()
	assert.NoError(t, forwardedError(nil))

	plain := errors.New("plain")
	assert.Same(t, plain, forwardedError(plain))

	// a refusal as the gRPC client of a remote backend returns it
	remote := httperror.NewFromPb(status.Error(codes.FailedPrecondition, "issuer is not pending"))
	require.Equal(t, codes.FailedPrecondition, remote.RPCStatus)
	err := forwardedError(remote)
	var e *httperror.Error
	require.True(t, errors.As(err, &e))
	assert.Equal(t, http.StatusConflict, e.HTTPStatus)
	assert.Equal(t, httperror.CodeConflict, e.Code)
	assert.Equal(t, codes.FailedPrecondition, e.RPCStatus)
	assert.Equal(t, "issuer is not pending", e.Message)

	notFound := httperror.NewFromPb(status.Error(codes.NotFound, "issuer not found"))
	err = forwardedError(notFound)
	require.True(t, errors.As(err, &e))
	assert.Equal(t, http.StatusNotFound, e.HTTPStatus)
	assert.Equal(t, httperror.CodeNotFound, e.Code)
}
