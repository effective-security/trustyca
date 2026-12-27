package auth

import (
	"context"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/server/service/shared"
)

// failedCheck returns the answer of a login that the service could not check,
// because a call of the DB or of the cache failed, or a stored secret cannot be
// read: Internal, HTTP 500, and HTTP 408 when the call failed because the
// request ended. A status that the
// error of the call carries is not kept: it says nothing of the login. The
// client gets msg, and the error is the cause of the answer (shared.CallError).
func failedCheck(ctx context.Context, err error, msg string) error {
	if db.IsCanceled(ctx, err) {
		return httperror.Timeout("%s", msg).WithCause(err).WithContext(ctx)
	}
	return shared.ServerError(ctx, err, msg)
}

// uncheckedKeyError marks the answer of a login with an API key that the
// service could not check, where the service decides it. Any other error of
// findAPIKey and validateHMAC refuses the key, whatever its status is.
type uncheckedKeyError struct {
	answer error
}

// Error returns the text of the answer
func (e *uncheckedKeyError) Error() string {
	return e.answer.Error()
}

// uncheckedKey marks the answer of a login whose API key was not checked
func uncheckedKey(answer error) error {
	return errors.WithStack(&uncheckedKeyError{answer: answer})
}

// uncheckedAnswer returns the answer that uncheckedKey marked, and nil for the
// refusal of a key
func uncheckedAnswer(err error) error {
	var unchecked *uncheckedKeyError
	if errors.As(err, &unchecked) {
		return unchecked.answer
	}
	return nil
}
