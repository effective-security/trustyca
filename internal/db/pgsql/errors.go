package pgsql

import (
	"context"
	"database/sql"
	"net"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xdb"
	"github.com/lib/pq"
)

// The unique constraints that a caller maps, as PostgreSQL names them in a
// violation (SQLSTATE 23505)
const (
	// UniqueProjectAlias is the alias of a project in its org
	UniqueProjectAlias = "unique_project_org_alias"
	// UniqueIssuerLabel is the label of an issuer in its org and project
	UniqueIssuerLabel = "unique_issuer_org_project_label"
	// UniqueIssuerSkid is the key identifier of an issuer, across the table
	UniqueIssuerSkid = "unique_issuer_skid"
	// UniqueCertificatePrefix is the prefix of the unique constraints of the
	// certificate table: the thumbprint, and the issuer and serial pair
	UniqueCertificatePrefix = "unique_certificate"
)

// The SQLSTATE of the errors of the driver that have a class of their own
const (
	// uniqueViolationCode is a unique constraint violation
	uniqueViolationCode = "23505"
	// badEncodingCode is a text that the encoding of the DB does not have: a
	// NUL character, or bytes that are not UTF-8
	badEncodingCode = "22021"
	// queryCanceledCode is a statement that was canceled: by the driver when
	// the context of the call ends, by the time limit of the DB, or by an
	// administrator
	queryCanceledCode = "57014"
)

// uniqueViolationMessage is how the driver words a unique violation; the
// fakes of the tests fail with the same message
const uniqueViolationMessage = "violates unique constraint"

// IsUniqueViolation reports whether the error is a unique constraint
// violation of a constraint whose name starts with the prefix; an empty
// prefix matches every unique constraint. The driver's error is matched by
// its SQLSTATE and constraint name; an error that only carries the
// driver's message, as the fakes of the tests return, by the message.
func IsUniqueViolation(err error, prefix string) bool {
	if err == nil {
		return false
	}
	var pqErr *pq.Error
	if errors.As(err, &pqErr) {
		return pqErr.Code == uniqueViolationCode && strings.HasPrefix(pqErr.Constraint, prefix)
	}
	msg := err.Error()
	return strings.Contains(msg, uniqueViolationMessage) && strings.Contains(msg, prefix)
}

// invalidValueError is a value of the caller that the DB does not store. It
// says what the error it marks says.
type invalidValueError struct {
	err error
}

func (e *invalidValueError) Error() string {
	return e.err.Error()
}

func (e *invalidValueError) Unwrap() error {
	return e.err
}

// InvalidValue marks the error of a write as a value of the caller that the DB
// does not store (IsInvalidValue), so that it is told from a failure of the DB
// by its type and not by its text; nil stays nil. The provider marks what it
// refuses of the rows and the requests that have such a value (validateRow); a
// fake of the DB does it for the models it validates.
func InvalidValue(err error) error {
	if err == nil {
		return nil
	}
	return errors.WithStack(&invalidValueError{err: err})
}

// IsInvalidValue reports whether the DB refused a value of the caller: the
// model does not take it (InvalidValue), or it is a text that the encoding of
// the DB does not have. Any other refusal is a failure of the server: a request
// that names no org scope, or a row or an event that the service composed.
func IsInvalidValue(err error) bool {
	var invalid *invalidValueError
	return errors.As(err, &invalid) || hasCode(err, badEncodingCode)
}

// IsCanceled reports whether the call failed because its context ended,
// canceled or past its deadline: the error says so itself. ctx is the context
// of the call, or the one it is made from. Three errors say so only when ctx
// did end: a statement that was canceled, which is also what the time limit of
// the DB and an administrator do, a transaction that is over, which database/sql
// rolls back when its context ends, and a connection that was not established,
// which has a time limit of its own. Any other failure is one of the DB, also
// after ctx ended.
func IsCanceled(ctx context.Context, err error) bool {
	var dial *net.OpError
	switch {
	case errors.As(err, &dial):
		return ctx.Err() != nil && errors.Is(err, ctx.Err())
	case hasCode(err, queryCanceledCode), errors.Is(err, sql.ErrTxDone):
		return ctx.Err() != nil
	}
	return errors.IsAny(err, context.Canceled, context.DeadlineExceeded)
}

// hasCode reports whether the error is the one of the driver with the SQLSTATE
func hasCode(err error, code string) bool {
	var pqErr *pq.Error
	return errors.As(err, &pqErr) && string(pqErr.Code) == code
}

// validateRow validates a row that has a value of the caller, as a name, a
// label or an uploaded certificate: what its model refuses is taken for that
// value (InvalidValue). A row that the service composed, or whose values of the
// caller it checked before, is validated with xdb.Validate: a refusal is then a
// defect of the server.
func validateRow(row xdb.Validator) error {
	return InvalidValue(row.Validate())
}
