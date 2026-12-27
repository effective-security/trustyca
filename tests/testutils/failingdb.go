package testutils

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"testing"

	"github.com/cockroachdb/errors"
)

// errNoBeginTx is the error of FailingStatement for a transaction over a
// driver that begins none with a context
var errNoBeginTx = errors.New("testutils: the driver begins no transaction with a context")

// FailingDB returns a DB of database/sql whose statements all fail with the
// error, as it is: for a failure that the configured DB does not give on
// request, as an error of the driver with a given text or type. A transaction
// begins and ends, and what runs in it fails. The DB is closed when the test
// ends.
func FailingDB(t testing.TB, failure error) *sql.DB {
	t.Helper()
	db := sql.OpenDB(failingConnector{failure: failure})
	t.Cleanup(func() {
		_ = db.Close()
	})
	return db
}

// failingConnector is the driver of FailingDB and makes its connections
type failingConnector struct {
	failure error
}

// Connect returns a connection whose statements fail
func (c failingConnector) Connect(context.Context) (driver.Conn, error) {
	return failingConn(c), nil
}

// Driver returns the connector, which opens no connection by name
func (c failingConnector) Driver() driver.Driver {
	return c
}

// Open is the open by name of driver.Driver, which sql.OpenDB does not call
func (c failingConnector) Open(string) (driver.Conn, error) {
	return failingConn(c), nil
}

// failingConn is a connection of FailingDB
type failingConn struct {
	failure error
}

// Prepare fails with the error: database/sql prepares every statement of a
// connection that runs none directly
func (c failingConn) Prepare(string) (driver.Stmt, error) {
	return nil, c.failure
}

// Close closes nothing
func (c failingConn) Close() error {
	return nil
}

// Begin returns a transaction that keeps nothing
func (c failingConn) Begin() (driver.Tx, error) {
	return failingTx{}, nil
}

// failingTx is a transaction of FailingDB
type failingTx struct{}

// Commit commits nothing
func (failingTx) Commit() error {
	return nil
}

// Rollback rolls nothing back
func (failingTx) Rollback() error {
	return nil
}

// FailingStatement returns a DB over the connector of another DB, whose
// statement with the given text fails with the error, as it is, and never
// reaches that DB; every other statement runs there. It is for the failure of
// one statement of a method that needs the ones before it, in a transaction or
// not. The DB is closed when the test ends.
func FailingStatement(t testing.TB, connector driver.Connector, statement string, failure error) *sql.DB {
	t.Helper()
	db := sql.OpenDB(statementConnector{
		Connector: connector,
		statement: statement,
		failure:   failure,
	})
	t.Cleanup(func() {
		_ = db.Close()
	})
	return db
}

// statementConnector is the driver of FailingStatement: the connections of
// another connector, with one statement that fails
type statementConnector struct {
	driver.Connector
	statement string
	failure   error
}

// Connect returns a connection of the connector, with the statement that fails
func (c statementConnector) Connect(ctx context.Context) (driver.Conn, error) {
	conn, err := c.Connector.Connect(ctx)
	if err != nil {
		return nil, err
	}
	return &statementConn{
		Conn:      conn,
		statement: c.statement,
		failure:   c.failure,
	}, nil
}

// statementConn is a connection of FailingStatement. It runs a statement the
// way its connection does, when that one runs statements with a context, and
// database/sql prepares it otherwise.
type statementConn struct {
	driver.Conn
	statement string
	failure   error
}

// fails tells whether the statement is the one that fails
func (c *statementConn) fails(query string) bool {
	return query == c.statement
}

// Prepare prepares a statement, unless it is the one that fails
func (c *statementConn) Prepare(query string) (driver.Stmt, error) {
	if c.fails(query) {
		return nil, c.failure
	}
	return c.Conn.Prepare(query)
}

// QueryContext runs a query, unless it is the one that fails
func (c *statementConn) QueryContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Rows, error) {
	if c.fails(query) {
		return nil, c.failure
	}
	queryer, ok := c.Conn.(driver.QueryerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return queryer.QueryContext(ctx, query, args)
}

// ExecContext runs a statement, unless it is the one that fails
func (c *statementConn) ExecContext(ctx context.Context, query string, args []driver.NamedValue) (driver.Result, error) {
	if c.fails(query) {
		return nil, c.failure
	}
	execer, ok := c.Conn.(driver.ExecerContext)
	if !ok {
		return nil, driver.ErrSkip
	}
	return execer.ExecContext(ctx, query, args)
}

// BeginTx begins a transaction of the connection, which has to begin one with
// a context
func (c *statementConn) BeginTx(ctx context.Context, opts driver.TxOptions) (driver.Tx, error) {
	beginner, ok := c.Conn.(driver.ConnBeginTx)
	if !ok {
		return nil, errNoBeginTx
	}
	return beginner.BeginTx(ctx, opts)
}

// CheckNamedValue converts an argument as the connection does
func (c *statementConn) CheckNamedValue(value *driver.NamedValue) error {
	checker, ok := c.Conn.(driver.NamedValueChecker)
	if !ok {
		return driver.ErrSkip
	}
	return checker.CheckNamedValue(value)
}
