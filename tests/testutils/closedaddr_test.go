package testutils_test

import (
	"net"
	"testing"

	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test_ClosedAddr checks what holds on every system: nothing answers at the
// address, and each call returns another one
func Test_ClosedAddr(t *testing.T) {
	t.Parallel()

	addr := testutils.ClosedAddr(t)
	host, port, err := net.SplitHostPort(addr)
	require.NoError(t, err)
	assert.Equal(t, "127.0.0.1", host)
	assert.NotEqual(t, "0", port)

	_, err = net.Dial("tcp", addr)
	assert.Error(t, err)

	assert.NotEqual(t, addr, testutils.ClosedAddr(t))
}
