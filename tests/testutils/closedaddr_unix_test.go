//go:build unix

package testutils_test

import (
	"net"
	"runtime"
	"syscall"
	"testing"

	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test_ClosedAddr_held checks what the bound socket adds: a connection is
// refused, and nobody can listen on the address during the test
func Test_ClosedAddr_held(t *testing.T) {
	t.Parallel()

	addr := testutils.ClosedAddr(t)
	_, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)

	_, err = net.Dial("tcp", addr)
	assert.ErrorIs(t, err, syscall.ECONNREFUSED)

	taken := []string{addr}
	if runtime.GOOS == "linux" {
		// elsewhere SO_REUSEADDR, which net.Listen sets, lets a listener bind
		// the wildcard address with a port that one address holds
		taken = append(taken, net.JoinHostPort("0.0.0.0", port))
	}
	for _, listen := range taken {
		_, err = net.Listen("tcp4", listen)
		assert.ErrorIs(t, err, syscall.EADDRINUSE, listen)
	}
}
