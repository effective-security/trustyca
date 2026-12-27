package shared

import (
	"context"
	"database/sql"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/xdb"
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
//   - a row that is not found is NotFound, HTTP 404;
//   - a value of the caller that the DB does not store (db.IsInvalidValue) is
//     InvalidArgument, HTTP 400;
//   - a call that ended with its context (db.IsCanceled), or any that failed
//     after the request ended, is DeadlineExceeded, HTTP 408;
//   - any other is a failure of the server: Internal, HTTP 500.
//
// The client gets msg, a fixed text that says nothing of the failure, and never
// the text of err. The error is the cause of the answer, and CallError does not
// log it: what writes the answer does, once, the log interceptor of the gRPC
// server or marshal.WriteJSON, except for NotFound. A caller that handles the
// answer itself logs its cause.
//
// A caller whose response has a path of its own for an outcome (a row that is
// not found, a conflict) maps it before. An error of a key provider is not for
// CallError: the client of a cloud returns errors with a gRPC status, which is
// not the one of the request.
//
// A nil err returns nil.
func CallError(ctx context.Context, err error, msg string) error {
	switch {
	case err == nil:
		return nil
	case hasStatus(err):
		return httperror.WrapWithCtx(ctx, err, msg)
	case isNotFound(err):
		return httperror.NotFound("%s", msg).WithCause(err).WithContext(ctx)
	case db.IsInvalidValue(err):
		return httperror.InvalidRequest("%s", msg).WithCause(err).WithContext(ctx)
	case ctx.Err() != nil || db.IsCanceled(err):
		return httperror.Timeout("%s", msg).WithCause(err).WithContext(ctx)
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

// isNotFound reports whether the DB has no such row, by the type of its error:
// xdb.IsNotFoundError also matches a text
func isNotFound(err error) bool {
	var notFound *xdb.ErrorNotFound
	return errors.As(err, &notFound) || errors.Is(err, sql.ErrNoRows)
}
