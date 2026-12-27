package testutils_test

import (
	"net"
	"syscall"
	"testing"

	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test_ClosedAddr checks both halves of the promise: a connection is
// refused, and nobody can start to listen on the port during the test
func Test_ClosedAddr(t *testing.T) {
	t.Parallel()

	addr := testutils.ClosedAddr(t)
	host, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1", host)
	assert.NotEqual(t, "0", port)

	_, err = net.Dial("tcp", addr)
	assert.ErrorIs(t, err, syscall.ECONNREFUSED)

	for _, listen := range []string{addr, net.JoinHostPort("0.0.0.0", port)} {
		_, err = net.Listen("tcp4", listen)
		assert.ErrorIs(t, err, syscall.EADDRINUSE, listen)
	}

	assert.NotEqual(t, addr, testutils.ClosedAddr(t))
}
