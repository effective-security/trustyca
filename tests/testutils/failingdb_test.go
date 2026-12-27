package testutils_test

import (
	"database/sql/driver"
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

func TestFailingStatement(t *testing.T) {
	t.Parallel()

	const (
		statement = "SELECT 1"
		failing   = "SELECT 2"
	)
	// the other DB answers every statement that reaches it with its error
	reached := errors.New("the statement reached the DB")
	failure := errors.New("pq: unexpected state")
	connector, ok := testutils.FailingDB(t, reached).Driver().(driver.Connector)
	require.True(t, ok)
	db := testutils.FailingStatement(t, connector, failing, failure)

	var one int
	assert.Same(t, failure, db.QueryRowContext(t.Context(), failing).Scan(&one))
	_, err := db.ExecContext(t.Context(), failing)
	assert.Same(t, failure, err)
	assert.Same(t, reached, db.QueryRowContext(t.Context(), statement).Scan(&one))
	_, err = db.ExecContext(t.Context(), statement)
	assert.Same(t, reached, err)

	// the driver of the other DB begins no transaction with a context
	_, err = db.BeginTx(t.Context(), nil)
	assert.EqualError(t, err, "testutils: the driver begins no transaction with a context")
}
