package shared

import (
	"context"
	"net/http"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xlog"
	"google.golang.org/grpc/codes"
)

var backendLogger = xlog.NewPackageLogger("github.com/effective-security/trustyca/server/service", "shared")

// Forward invokes a Backend RPC with the original caller context and
// preserves the CA error contract for local and remote calls.
func Forward[Req, Res any](ctx context.Context, locator *BackendLocator, req Req, method func(privpb.BackendServer, context.Context, Req) (Res, error)) (Res, error) {
	var zero Res
	be, err := locator.resolve(ctx)
	if err != nil {
		return zero, err
	}
	res, err := method(be, ctx, req)
	if err != nil {
		return zero, forwardedError(err)
	}
	return res, nil
}

// resolve returns the backend; without a locator the CA is not
// configured, and a backend that cannot be reached is not available
func (l *BackendLocator) resolve(ctx context.Context) (privpb.BackendServer, error) {
	if l == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.Unavailable, "CA is not configured")
	}
	be, err := l.Backend()
	if err != nil {
		backendLogger.ContextKV(ctx, xlog.ERROR,
			"reason", "backend",
			"err", err.Error())
		return nil, httperror.NewGrpcFromCtx(ctx, codes.Unavailable, "CA is not available")
	}
	return be, nil
}

// forwardedError restores the HTTP status of a refusal that the state of
// the org or the issuer causes when it comes back from a remote backend:
// the CA answers every FailedPrecondition with preconditionFailed (HTTP 409
// conflict), while porto gives a converted gRPC FailedPrecondition the HTTP
// status of its own table (400 bad_request)
func forwardedError(err error) error {
	var e *httperror.Error
	if errors.As(err, &e) && e.RPCStatus == codes.FailedPrecondition {
		e.HTTPStatus = http.StatusConflict
		e.Code = httperror.CodeConflict
	}
	return err
}
