package pgsql

import (
	"context"
	"database/sql"
	"fmt"
	"io"
	"os"
	"strings"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/metricskey"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xdb/pkg/flake"
	"github.com/effective-security/xdb/pkg/notifier"
	"github.com/effective-security/xdb/xsql"
	"github.com/effective-security/xlog"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/trustyca/internal/db", "pgsql")

// closedMessage is what database/sql answers to a statement on a closed DB
const closedMessage = "sql: database is closed"

// Provider represents SQL client instance
type Provider struct {
	prov xdb.Provider
	tx   xdb.Tx
	sql  xdb.DB

	// lock guards the fields below; no call to the DB is made under it, so
	// that Close never waits for a DB that does not answer.
	//
	// prov.Close clears what prov.BeginTx reads: it never runs while a
	// BeginTx is inside prov, and none enters once closed is set. Close
	// calls it when no BeginTx is inside, else the last one to leave does.
	lock      sync.Mutex
	closed    bool
	beginning int
}

// New creates a Provider instance
func New(p xdb.Provider) (*Provider, error) {
	prov := &Provider{
		prov: p,
		sql:  p.DB(),
		tx:   p.Tx(),
	}

	return prov, nil
}

// Builder returns SQL dialect
func (p *Provider) Builder() xsql.SQLDialect {
	return xsql.Postgres
}

func (p *Provider) ConnectionString() string {
	return p.prov.ConnectionString()
}

func (p *Provider) Name() string {
	return p.prov.Name()
}

// BeginTx starts a transaction.
//
// The provided context is used until the transaction is committed or rolled back.
// If the context is cancelled, the sql package will roll back
// the transaction. Tx.Commit will return an error if the context provided to
// BeginTx is cancelled.
//
// The provided TxOptions is optional and may be nil if defaults should be used.
// If a non-default isolation level is used that the driver doesn't support,
// an error will be returned.
//
// A closed provider returns an error, as it does for a statement. A call that was
// under way when the provider was closed can still return a transaction, which
// goes on as the ones that were open.
func (p *Provider) BeginTx(ctx context.Context, opts *sql.TxOptions) (xdb.Provider, error) {
	if !p.enterBegin() {
		return nil, errors.New(closedMessage)
	}
	defer p.leaveBegin()
	tx, err := p.prov.BeginTx(ctx, opts)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	return New(tx)
}

// enterBegin counts a BeginTx in, unless the provider is closed
func (p *Provider) enterBegin() bool {
	p.lock.Lock()
	defer p.lock.Unlock()
	if p.closed {
		return false
	}
	p.beginning++
	return true
}

// leaveBegin counts a BeginTx out. The last one ends a close that found it
// inside; the error is only logged, since that Close returned.
func (p *Provider) leaveBegin() {
	p.lock.Lock()
	p.beginning--
	last := p.closed && p.beginning == 0
	p.lock.Unlock()
	if last {
		_ = p.closeProv()
	}
}

// markClosed refuses the next BeginTx. It returns whether the caller closes
// prov: it is the first close, and no BeginTx is inside.
func (p *Provider) markClosed() bool {
	p.lock.Lock()
	defer p.lock.Unlock()
	if p.closed {
		return false
	}
	p.closed = true
	return p.beginning == 0
}

func (p *Provider) closeProv() error {
	err := p.prov.Close()
	if err != nil {
		logger.KV(xlog.ERROR, "err", err)
	}
	return err
}

// Close connection and release resources. The provider of a transaction rolls
// it back unless it is committed. The provider of a DB waits for no call under
// way: the transactions that are open go on until they end. Closed again, it
// returns nil.
func (p *Provider) Close() error {
	if p.tx != nil {
		return p.closeProv()
	}
	// first, so that the statements fail and the calls that wait for a
	// connection of the pool return
	var err error
	if pool, ok := p.sql.(io.Closer); ok {
		err = errors.WithStack(pool.Close())
		if err != nil {
			logger.KV(xlog.ERROR, "reason", "close_pool", "err", err)
		}
	}
	if p.markClosed() {
		err = errors.CombineErrors(err, p.closeProv())
	}
	return err
}

// DB returns underlying DB connection
func (p *Provider) DB() xdb.DB {
	return p.sql
}

// Tx returns underlying DB transaction
func (p *Provider) Tx() xdb.Tx {
	return p.tx
}

// NextID returns unique ID
func (p *Provider) NextID() xdb.ID {
	return p.prov.NextID()
}

// IDTime returns time when ID was generated
func (p *Provider) IDTime(id uint64) time.Time {
	return p.prov.IDTime(id)
}

// QueryContext executes a query that returns rows, typically a SELECT.
// The args are for any placeholder parameters in the query.
func (p *Provider) QueryContext(ctx context.Context, query string, args ...any) (*sql.Rows, error) {
	return p.prov.QueryContext(ctx, query, args...)
}

// QueryRowContext executes a query that is expected to return at most one row.
// QueryRowContext always returns a non-nil value. Errors are deferred until
// Row's Scan method is called.
// If the query selects no rows, the *Row's Scan will return ErrNoRows.
// Otherwise, the *Row's Scan scans the first selected row and discards
// the rest.
func (p *Provider) QueryRowContext(ctx context.Context, query string, args ...any) *sql.Row {
	return p.prov.QueryRowContext(ctx, query, args...)
}

// ExecContext executes a query without returning any rows.
// The args are for any placeholder parameters in the query.
func (p *Provider) ExecContext(ctx context.Context, query string, args ...any) (sql.Result, error) {
	return p.prov.ExecContext(ctx, query, args...)
}

func (p *Provider) Commit() error {
	return p.prov.Commit()
}

func (p *Provider) Rollback() error {
	return p.prov.Rollback()
}

// DbSlowMethodMilliseconds defines the maximum number of Milliseconds to define a DB operation slow
var DbSlowMethodMilliseconds = 500

// DbMeasureSince emit DB operation perf, and logs a Warning for slow operations
func DbMeasureSince(start time.Time) {
	method, _, _ := xlog.Caller(2)
	DbMeasureQuerySince(method, start)
}

// DbMeasureQuerySince emit DB operation perf, and logs a Warning for slow operations
func DbMeasureQuerySince(query string, start time.Time) {
	elapsedMS := time.Since(start).Milliseconds()
	if elapsedMS > int64(DbSlowMethodMilliseconds) {
		logger.KV(xlog.DEBUG, "reason", "slow", "db", "trustycadb", "query", query, "ms", elapsedMS)
	}
	metricskey.PerfDbOperation.MeasureSince(start, query)

	if idx := strings.Index(query, "_"); idx >= 0 {
		query = query[:idx]
	}
	// Count the number of queries, without the suffix
	metricskey.StatsDbQueryCount.IncrCounter(1, query)
}

// CheckErrIDConflict prints decomposed ID if error is ID conflict: a unique
// violation of the driver, by its SQLSTATE and never by its text
func (p *Provider) CheckErrIDConflict(ctx context.Context, err error, id uint64) {
	if IsUniqueViolation(err, "") {
		n, f, l := xlog.Caller(2)
		caller := fmt.Sprintf("%s [%s:%d]", n, f, l)

		itTime := p.IDTime(id)
		vals := flake.Decompose(id)
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "duplicate_key",
			"id", id,
			"id_time", itTime.Format(time.RFC3339),
			"id_meta", vals,
			"caller", caller,
			"process", os.Args[0],
		)
	}
}

func (p *Provider) NewNotificationsListener() notifier.Listener {
	return notifier.NewListener(p, 10*time.Millisecond, time.Minute)
}
