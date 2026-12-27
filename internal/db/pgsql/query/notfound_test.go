package query_test

import (
	"context"
	"database/sql"
	stderrors "errors"
	"fmt"
	"os"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// wordsOfNoRows is a failure of the DB whose text has the words of
// sql.ErrNoRows
const wordsOfNoRows = "pq: unexpected state: no rows in result set"

// textError is an error of a type of its own that says the text
type textError string

func (e textError) Error() string {
	return string(e)
}

// failedRead returns a failure with the stack of this function
func failedRead() error {
	return errors.New("connection reset")
}

func TestIsNotFound(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		err  error
		exp  bool
	}{
		{"nil", nil, false},
		{"no rows", sql.ErrNoRows, true},
		{"wrapped", errors.WithMessage(errors.Errorf("read: %w", sql.ErrNoRows), "org"), true},
		{"joined", errors.Join(errors.New("rollback failed"), sql.ErrNoRows), true},
		{"provider", query.NotFound(sql.ErrNoRows, "org", 1), true},
		{"wrapped provider", errors.WithMessage(xdb.NewErrorNotFound(nil, "org", 1), "read"), true},
		{"text of no rows", errors.New("read: sql: no rows in result set"), false},
		{"text of no rows from the provider", query.NotFound(errors.New(wordsOfNoRows), "org", 1), false},
		{"same text", stderrors.New(sql.ErrNoRows.Error()), false},
		{"same text wrapped", errors.WithMessage(stderrors.New(sql.ErrNoRows.Error()), "org"), false},
		{"text", errors.New("record not found: org: 1"), false},
	} {
		assert.Equal(t, tc.exp, query.IsNotFound(tc.err), tc.name)
	}
}

func TestIsNoRows(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		err  error
		exp  bool
	}{
		{"nil", nil, false},
		{"no rows", sql.ErrNoRows, true},
		{"wrapped", errors.Wrap(sql.ErrNoRows, "read"), true},
		{"joined", stderrors.Join(errors.New("rollback failed"), sql.ErrNoRows), true},
		{"not found of the provider", query.NotFound(sql.ErrNoRows, "org", 1), true},
		{"not found without no rows", xdb.NewErrorNotFound(nil, "org", 1), false},
		{"same type and text", stderrors.New(sql.ErrNoRows.Error()), false},
		{"another type, same text", textError(sql.ErrNoRows.Error()), false},
		{"text with the words", errors.New(wordsOfNoRows), false},
		{"transaction over", sql.ErrTxDone, false},
	} {
		assert.Equal(t, tc.exp, query.IsNoRows(tc.err), tc.name)
	}
}

// TestNotFound checks what NotFound returns: the not-found error of the
// provider for sql.ErrNoRows itself, as it is or wrapped, and any other error
// as it is, whatever its text says
func TestNotFound(t *testing.T) {
	t.Parallel()

	const (
		table   = "org"
		id      = 1
		message = "record not found: org: 1"
	)
	sameText := stderrors.New(sql.ErrNoRows.Error())

	assert.NoError(t, query.NotFound(nil, table, id), "nil stays nil")

	for _, tc := range []struct {
		name string
		err  error
		// made tells that the not-found error of the table and the ID is made
		// of the error
		made bool
	}{
		{name: "no rows", err: sql.ErrNoRows, made: true},
		{name: "wrapped by the standard library", err: &os.PathError{Op: "read", Path: table, Err: sql.ErrNoRows}, made: true},
		{name: "wrapped with a stack", err: errors.WithStack(sql.ErrNoRows), made: true},
		{name: "wrapped with a message", err: errors.Wrap(sql.ErrNoRows, "read"), made: true},
		{name: "wrapped in a text", err: errors.Errorf("read: %w", sql.ErrNoRows), made: true},
		{name: "joined", err: stderrors.Join(errors.New("rollback failed"), sql.ErrNoRows), made: true},
		// the one of another read, which has sql.ErrNoRows, is the cause of
		// the one of this read
		{name: "not found of another read", err: query.NotFound(sql.ErrNoRows, "project", 2), made: true},
		// the one that has no sql.ErrNoRows stays the row that it names
		{name: "not found without no rows", err: xdb.NewErrorNotFound(nil, "project", 2)},
		{name: "same type and text", err: sameText},
		{name: "same type and text, wrapped", err: errors.WithStack(sameText)},
		{name: "another type, same text", err: textError(sql.ErrNoRows.Error())},
		{name: "text with the words", err: errors.New(wordsOfNoRows)},
		{name: "driver with the words", err: &pq.Error{Code: "XX000", Message: "no rows in result set"}},
		{name: "canceled", err: context.Canceled},
		{name: "deadline", err: context.DeadlineExceeded},
		{name: "transaction over", err: sql.ErrTxDone},
	} {
		got := query.NotFound(tc.err, table, id)
		require.Error(t, got, tc.name)
		// the stack of the caller, and under it what NotFound returns
		assert.Contains(t, fmt.Sprintf("%+v", got), "TestNotFound", tc.name)
		under := errors.UnwrapOnce(got)

		var notFound *xdb.ErrorNotFound
		if !tc.made {
			assert.True(t, under == tc.err, "%s: the error itself, not %T", tc.name, under)
			assert.EqualError(t, got, tc.err.Error(), tc.name)
			assert.Equal(t, query.IsNotFound(tc.err), query.IsNotFound(got), tc.name)
			assert.Equal(t, errors.As(tc.err, &notFound), errors.As(got, &notFound), tc.name)
			assert.False(t, stderrors.Is(got, sql.ErrNoRows), tc.name)
			continue
		}
		require.IsType(t, notFound, under, tc.name)
		require.True(t, errors.As(under, &notFound), tc.name)
		assert.Equal(t, table, notFound.Table, tc.name)
		assert.Equal(t, "1", notFound.ID, tc.name)
		assert.True(t, notFound.Err == tc.err, "%s: the cause is the error itself, not %T", tc.name, notFound.Err)
		assert.EqualError(t, got, message, tc.name)
		assert.True(t, query.IsNotFound(got), tc.name)
		assert.True(t, stderrors.Is(got, sql.ErrNoRows), tc.name)
	}
}

// TestNotFound_Kept checks what NotFound keeps of an error that is not
// sql.ErrNoRows: the error of the driver with its SQLSTATE, and the stack
func TestNotFound_Kept(t *testing.T) {
	t.Parallel()

	driverErr := &pq.Error{Code: "23505", Constraint: "unique_org_alias", Message: wordsOfNoRows}
	var pqErr *pq.Error
	require.True(t, errors.As(query.NotFound(errors.WithStack(driverErr), "org", 1), &pqErr))
	assert.Same(t, driverErr, pqErr)

	trace := fmt.Sprintf("%+v", query.NotFound(failedRead(), "org", 1))
	assert.Contains(t, trace, "failedRead", "the stack of the error")
	assert.Contains(t, trace, "TestNotFound_Kept", "the stack of the caller")
}

// TestNotFound_ID checks the ID of the message, by the type of the key
func TestNotFound_ID(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		id   any
		exp  string
	}{
		{"number", uint64(123), "record not found: org: 123"},
		{"ID", xdb.NewID(123), "record not found: org: 123"},
		{"text", "cp_alias", "record not found: org: cp_alias"},
		{"composed", fmt.Sprintf("%d/%s", 1, "alias"), "record not found: org: 1/alias"},
	} {
		assert.EqualError(t, query.NotFound(sql.ErrNoRows, "org", tc.id), tc.exp, tc.name)
	}
}
