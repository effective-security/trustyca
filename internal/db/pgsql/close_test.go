package pgsql_test

import (
	"bytes"
	"context"
	"database/sql"
	"fmt"
	"net/url"
	"os"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/pgsql"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/x/configloader"
	"github.com/effective-security/x/flake"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const closedDB = "sql: database is closed"

// openProvider opens a provider of its own, that the test closes
func openProvider(t *testing.T) db.Provider {
	t.Helper()
	cfg, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	p, err := db.New(cfg.SQL.DataSource, nil, 0, 0, flake.DefaultIDGenerator)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, p.Close(), "closed again") })
	return p
}

// TestNew_MigrationConnection opens the DB with its migrations and closes it:
// the connection of the migrations goes back to the pool, and is not left open
// after the close
func TestNew_MigrationConnection(t *testing.T) {
	cfg, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	source, err := configloader.ResolveValue(cfg.SQL.DataSource)
	require.NoError(t, err)
	u, err := url.Parse(strings.TrimSpace(source))
	require.NoError(t, err)
	name := fmt.Sprintf("migrations-%d", flake.DefaultIDGenerator.NextID())
	params := u.Query()
	params.Set("application_name", name)
	u.RawQuery = params.Encode()

	observer := openProvider(t)
	connections := func() int {
		var count int
		require.NoError(t, observer.DB().QueryRowContext(ctx,
			"SELECT count(*) FROM pg_stat_activity WHERE application_name = $1", name).Scan(&count))
		return count
	}
	p, err := db.New(u.String(), os.DirFS(cfg.SQL.MigrationsDir), 0, 0, flake.DefaultIDGenerator)
	require.NoError(t, err)
	pool := p.DB().(*sql.DB)
	require.NoError(t, pool.PingContext(ctx))
	assert.Zero(t, pool.Stats().InUse, "taken from the pool and not returned")
	require.NoError(t, p.Close())
	// the server ends the session of a closed connection a little later
	assert.Eventually(t, func() bool { return connections() == 0 }, 10*time.Second, 10*time.Millisecond)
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

// stuckDB is a DB that does not answer: its BeginTx returns when the test
// releases it, whatever is closed meanwhile
type stuckDB struct {
	xdb.Provider
	entered chan struct{}
	release chan struct{}
	tx      xdb.Provider
	err     error

	inside     atomic.Int32
	poolClosed atomic.Int32
	closed     atomic.Int32
	// closedInside is set by a Close while a BeginTx is inside
	closedInside atomic.Bool
}

func (p *stuckDB) DB() xdb.DB { return &stuckPool{p: p} }
func (p *stuckDB) Tx() xdb.Tx { return nil }

func (p *stuckDB) BeginTx(context.Context, *sql.TxOptions) (xdb.Provider, error) {
	p.inside.Add(1)
	defer p.inside.Add(-1)
	p.entered <- struct{}{}
	<-p.release
	return p.tx, p.err
}

func (p *stuckDB) Close() error {
	if p.inside.Load() > 0 {
		p.closedInside.Store(true)
	}
	p.closed.Add(1)
	return errors.New("close failed")
}

type stuckPool struct {
	xdb.DB
	p *stuckDB
}

func (d *stuckPool) Close() error {
	d.p.poolClosed.Add(1)
	return nil
}

// begunTx is the transaction a stuckDB begins
type begunTx struct {
	xdb.Provider
	closed atomic.Int32
}

func (p *begunTx) DB() xdb.DB { return p }
func (p *begunTx) Tx() xdb.Tx { return p }

func (p *begunTx) Close() error {
	p.closed.Add(1)
	return nil
}

// TestProvider_Close_Stuck closes a provider while the DB does not answer two
// calls that begin a transaction: Close does not wait for them, and the last one
// closes what they use
func TestProvider_Close_Stuck(t *testing.T) {
	const calls = 2
	begun := &begunTx{}
	tcases := []struct {
		name string
		tx   xdb.Provider
		err  error
	}{
		{name: "begun", tx: begun},
		{name: "failed", err: errors.New("no answer")},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			var out bytes.Buffer
			xlog.SetFormatter(xlog.NewStringFormatter(&out))
			t.Cleanup(func() { xlog.SetFormatter(xlog.NewStringFormatter(os.Stderr)) })

			stuck := &stuckDB{
				entered: make(chan struct{}),
				release: make(chan struct{}),
				tx:      tc.tx,
				err:     tc.err,
			}
			p, err := pgsql.New(stuck)
			require.NoError(t, err)

			type result struct {
				tx  xdb.Provider
				err error
			}
			results := make(chan result, calls)
			for range calls {
				go func() {
					tx, err := p.BeginTx(ctx, nil)
					results <- result{tx: tx, err: err}
				}()
				<-stuck.entered
			}

			closed := make(chan error, 1)
			go func() { closed <- p.Close() }()
			select {
			case err = <-closed:
				require.NoError(t, err)
			case <-time.After(10 * time.Second):
				close(stuck.release)
				require.Fail(t, "Close waits for BeginTx")
			}
			assert.EqualValues(t, 1, stuck.poolClosed.Load())
			_, err = p.BeginTx(ctx, nil)
			assert.EqualError(t, err, closedDB)

			for i := range calls {
				assert.Zero(t, stuck.closed.Load(), "closed under call %d", i)
				stuck.release <- struct{}{}
				res := <-results
				if tc.err != nil {
					assert.ErrorIs(t, res.err, tc.err)
					continue
				}
				// it began before the close: it ends like the other open ones
				require.NoError(t, res.err)
				require.NoError(t, res.tx.Close())
				assert.EqualValues(t, i+1, begun.closed.Load())
			}
			assert.EqualValues(t, 1, stuck.closed.Load())
			assert.False(t, stuck.closedInside.Load())
			assert.Contains(t, out.String(), "close failed", "nobody gets the error")

			assert.NoError(t, p.Close(), "closed twice")
			assert.EqualValues(t, 1, stuck.closed.Load())
		})
	}
}

// TestProvider_Close_Error covers the error of a close without a call under way
func TestProvider_Close_Error(t *testing.T) {
	stuck := &stuckDB{}
	p, err := pgsql.New(stuck)
	require.NoError(t, err)
	assert.EqualError(t, p.Close(), "close failed")
	assert.NoError(t, p.Close(), "closed twice")
	assert.EqualValues(t, 1, stuck.closed.Load())
}
