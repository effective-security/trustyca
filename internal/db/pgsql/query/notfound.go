package query

import (
	"database/sql"
	stderrors "errors"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xdb"
)

// IsNotFound reports whether the DB has no such row, by the type of its error:
// the one of the provider (xdb.ErrorNotFound), or sql.ErrNoRows. Use it, and
// not xdb.IsNotFoundError, which also takes any error whose text has the words
// of sql.ErrNoRows: a failure of the DB would be answered as a row that is not
// there. sql.ErrNoRows is compared with errors.Is of the standard library, by
// identity: the one of cockroachdb also takes another error of the same type
// and text.
func IsNotFound(err error) bool {
	var notFound *xdb.ErrorNotFound
	return errors.As(err, &notFound) || stderrors.Is(err, sql.ErrNoRows)
}
