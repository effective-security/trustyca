package testutils

import (
	"net"
	"strconv"
	"syscall"
	"testing"

	"github.com/stretchr/testify/require"
)

// ClosedAddr returns an address of 127.0.0.1 that refuses every connection
// until the test ends: the server that does not answer, for the test of a
// client. The port is bound to a socket that never listens, so the kernel
// refuses a connection to it and no other process can listen there, which
// the port of a closed listener does not promise.
func ClosedAddr(t testing.TB) string {
	t.Helper()
	// a listener of the net package always listens: the socket is made here.
	// SO_REUSEADDR stays off, or a listener that sets it could share the port.
	fd, err := syscall.Socket(syscall.AF_INET, syscall.SOCK_STREAM, 0)
	require.NoError(t, err)
	t.Cleanup(func() { _ = syscall.Close(fd) })
	syscall.CloseOnExec(fd)

	loopback := [4]byte{127, 0, 0, 1}
	require.NoError(t, syscall.Bind(fd, &syscall.SockaddrInet4{Addr: loopback}))
	bound, err := syscall.Getsockname(fd)
	require.NoError(t, err)
	addr, ok := bound.(*syscall.SockaddrInet4)
	require.True(t, ok, "unexpected socket address: %T", bound)
	return net.JoinHostPort(net.IP(loopback[:]).String(), strconv.Itoa(addr.Port))
}
