package testutils_test

import (
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestFailingDB(t *testing.T) {
	t.Parallel()

	const statement = "SELECT 1"
	failure := errors.New("pq: unexpected state")
	db := testutils.FailingDB(t, failure)

	var one int
	assert.Same(t, failure, db.QueryRowContext(t.Context(), statement).Scan(&one))
	_, err := db.QueryContext(t.Context(), statement)
	assert.Same(t, failure, err)
	_, err = db.ExecContext(t.Context(), statement)
	assert.Same(t, failure, err)

	// a transaction begins and ends, and its statements fail
	tx, err := db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	_, err = tx.ExecContext(t.Context(), statement)
	assert.Same(t, failure, err)
	require.NoError(t, tx.Rollback())
	tx, err = db.BeginTx(t.Context(), nil)
	require.NoError(t, err)
	require.NoError(t, tx.Commit())
}
