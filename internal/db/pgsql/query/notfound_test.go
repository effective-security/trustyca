package query_test

import (
	"database/sql"
	stderrors "errors"
	"fmt"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
)

func TestIsNotFound(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		err  error
		exp  bool
	}{
		{"nil", nil, false},
		{"no rows", sql.ErrNoRows, true},
		{"wrapped", errors.WithMessage(fmt.Errorf("read: %w", sql.ErrNoRows), "org"), true},
		{"joined", errors.Join(errors.New("rollback failed"), sql.ErrNoRows), true},
		{"provider", xdb.CheckNotFoundError(sql.ErrNoRows, "org", 1), true},
		{"wrapped provider", errors.WithMessage(xdb.NewErrorNotFound(nil, "org", 1), "read"), true},
		{"text of no rows", errors.New("read: sql: no rows in result set"), false},
		{"same text", stderrors.New(sql.ErrNoRows.Error()), false},
		{"same text wrapped", errors.WithMessage(stderrors.New(sql.ErrNoRows.Error()), "org"), false},
		{"text", errors.New("record not found: org: 1"), false},
	} {
		assert.Equal(t, tc.exp, query.IsNotFound(tc.err), tc.name)
	}
}
