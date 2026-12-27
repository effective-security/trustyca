package shared

import (
	"context"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/internal/db"
	"google.golang.org/grpc/status"
)

// CallError returns the answer of a service for a call that failed and whose
// error the service does not map itself: a call of the DB, of what reads the DB
// for the service (the authorizer, the issuer registry), or of an encoder. The
// class of the error decides the status, by its type and never by its text,
// which may have the words of any status ("driver: bad connection", "server not
// found"):
//
//   - an *httperror.Error, or another error with a gRPC status, keeps its
//     status;
//   - a row that is not found (db.IsNotFound) is NotFound, HTTP 404;
//   - a value of the caller that the DB does not store (db.IsInvalidValue) is
//     InvalidArgument, HTTP 400;
//   - a call that failed because its context ended (db.IsCanceled) is
//     DeadlineExceeded, HTTP 408;
//   - any other is a failure of the server: Internal, HTTP 500, also after the
//     request ended: no client reads that answer, and the log has the failure.
//
// The client gets msg, a fixed text that says nothing of the failure, and never
// the text of err. The error is the cause of the answer, and CallError does not
// log it: what writes the answer does, once, the log interceptor of the gRPC
// server or marshal.WriteJSON, except for NotFound. A caller that handles the
// answer itself logs its cause.
//
// A caller whose response has a path of its own for an outcome (a row that is
// not found, a conflict) maps it before. The status of an error is the answer
// only when the error is of this service: a call of another one, as the KMS of
// a cloud, is for ServerError.
//
// A nil err returns nil.
func CallError(ctx context.Context, err error, msg string) error {
	switch {
	case err == nil:
		return nil
	case hasStatus(err):
		return httperror.WrapWithCtx(ctx, err, msg)
	case db.IsNotFound(err):
		return httperror.NotFound("%s", msg).WithCause(err).WithContext(ctx)
	case db.IsInvalidValue(err):
		return httperror.InvalidRequest("%s", msg).WithCause(err).WithContext(ctx)
	case db.IsCanceled(ctx, err):
		return httperror.Timeout("%s", msg).WithCause(err).WithContext(ctx)
	}
	return ServerError(ctx, err, msg)
}

// ServerError returns the answer of a service for a failed call of what is not
// the service's own and may have errors with a status, as the client of a cloud
// KMS that signs a token, protects a secret or has the keys of an org: always
// a failure of the server, Internal, HTTP 500. The status of the error is the
// answer of the callee to this service and says nothing of the request, so it
// is not kept: the caller is not told that it has no access because the server
// has none.
//
// The client gets msg, and the error is the cause of the answer, as with
// CallError. A nil err returns nil.
func ServerError(ctx context.Context, err error, msg string) error {
	if err == nil {
		return nil
	}
	return httperror.Unexpected("%s", msg).WithCause(err).WithContext(ctx)
}

// hasStatus reports whether the error is, or wraps, one that has the status of
// its answer
func hasStatus(err error) bool {
	var many *httperror.ManyError
	var rpc interface {
		GRPCStatus() *status.Status
	}
	return errors.As(err, &many) || errors.As(err, &rpc)
}
