package query

import (
	"database/sql"
	stderrors "errors"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xdb"
)

// NotFound returns the error of a read of one row as the provider returns it.
// sql.ErrNoRows, which database/sql gives when the statement returned no row,
// becomes the not-found error of the provider (xdb.ErrorNotFound) of the table
// and the ID, which says "record not found: table: id" and keeps the error as
// its cause. Any other error is returned as it is, with its type and what it
// wraps, so that its class is still read from it; nil stays nil. Both get the
// stack of the caller.
//
// Use it, and not xdb.CheckNotFoundError, which also takes any error whose
// text has the words of sql.ErrNoRows: a failure of the DB would be a row that
// is not there, whatever IsNotFound asks after it. sql.ErrNoRows is compared
// as in IsNotFound.
func NotFound(err error, table string, id any) error {
	if IsNoRows(err) {
		return errors.WithStack(xdb.NewErrorNotFound(err, table, id))
	}
	return errors.WithStack(err)
}

// IsNotFound reports whether the DB has no such row, by the type of its error:
// the one of the provider (xdb.ErrorNotFound), or sql.ErrNoRows. Use it, and
// not xdb.IsNotFoundError, which also takes any error whose text has the words
// of sql.ErrNoRows: a failure of the DB would be answered as a row that is not
// there. sql.ErrNoRows is compared with errors.Is of the standard library, by
// identity: the one of cockroachdb also takes another error of the same type
// and text.
func IsNotFound(err error) bool {
	var notFound *xdb.ErrorNotFound
	return errors.As(err, &notFound) || IsNoRows(err)
}

// IsNoRows reports whether the error is, or wraps, sql.ErrNoRows itself: the
// statement returned no row. A statement whose condition says more than that
// the row is not there, as a move of a ceremony, asks it; the reads of one row
// return their error through NotFound. It is the one comparison of
// sql.ErrNoRows, with errors.Is of the standard library, by identity: the one
// of cockroachdb also takes another error of the same type and text, and a
// failure with that text is not a statement that returned no row.
func IsNoRows(err error) bool {
	return stderrors.Is(err, sql.ErrNoRows)
}
