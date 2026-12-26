package pgsql_test

import (
	"database/sql"
	"sync"
	"testing"
	"time"

	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/x/flake"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const closedDB = "sql: database is closed"

// openProvider opens a provider of its own, that the test closes
func openProvider(t *testing.T) db.Provider {
	t.Helper()
	cfg, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	p, err := db.New(cfg.SQL.DataSource, "", 0, 0, flake.DefaultIDGenerator)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, p.Close(), "closed again") })
	return p
}

// TestProvider_Close_Concurrent closes a provider while goroutines begin
// transactions on it: each of them gets an error
func TestProvider_Close_Concurrent(t *testing.T) {
	p := openProvider(t)
	const workers = 8
	var begun, ended sync.WaitGroup
	begun.Add(workers)
	errs := make([]error, workers)
	for i := range workers {
		ended.Go(func() {
			first := sync.OnceFunc(begun.Done)
			defer first()
			for errs[i] == nil {
				tx, err := p.BeginTx(ctx, nil)
				if err != nil {
					errs[i] = err
					return
				}
				first()
				errs[i] = tx.Close()
			}
		})
	}
	begun.Wait()
	require.NoError(t, p.Close())
	ended.Wait()
	for _, err := range errs {
		assert.EqualError(t, err, closedDB)
	}
	_, err := p.BeginTx(ctx, nil)
	assert.EqualError(t, err, closedDB)
}

// TestProvider_Close_Transaction closes a provider with an open transaction,
// which ends as if it was not closed, and a call that waits for its connection,
// which fails
func TestProvider_Close_Transaction(t *testing.T) {
	p := openProvider(t)
	pool := p.DB().(*sql.DB)
	pool.SetMaxOpenConns(1)
	tx, err := p.BeginTx(ctx, nil)
	require.NoError(t, err)

	waiting := make(chan error, 1)
	go func() {
		_, err := p.BeginTx(ctx, nil)
		waiting <- err
	}()
	require.Eventually(t, func() bool { return pool.Stats().WaitCount == 1 }, 10*time.Second, time.Millisecond)

	require.NoError(t, p.Close())
	assert.EqualError(t, <-waiting, closedDB)

	var one int
	require.NoError(t, tx.QueryRowContext(ctx, "SELECT 1").Scan(&one))
	assert.Equal(t, 1, one)
	require.NoError(t, tx.Commit())
	assert.NoError(t, tx.Close(), "closed after its commit")
}
