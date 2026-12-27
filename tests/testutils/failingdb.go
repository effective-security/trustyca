package testutils

import (
	"context"
	"database/sql"
	"database/sql/driver"
	"testing"
)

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
