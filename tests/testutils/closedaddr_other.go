//go:build !unix

package testutils

import "testing"

// ClosedAddr returns an address of 127.0.0.1 at which nothing listens: the
// server that does not answer, for the test of a client. The port is the one
// of a listener that was opened and closed, since a socket that is bound and
// never listens needs the calls of each system: another process can listen
// there before the test ends, though that is unlikely.
func ClosedAddr(t testing.TB) string {
	t.Helper()
	return CreateBindAddr("127.0.0.1")
}
