package admin_test

import (
	"strings"
	"testing"

	"github.com/alecthomas/kong"
	"github.com/effective-security/trustyca/internal/ctl/admin"
	"github.com/effective-security/trustyca/internal/ctl/ctlsuite"
	xctl "github.com/effective-security/x/ctl"
	"github.com/stretchr/testify/require"
	"github.com/stretchr/testify/suite"
)

type testSuiteGrpc struct {
	ctlsuite.TestSuiteGrpc
}

func TestRpc(t *testing.T) {
	suite.Run(t, new(testSuiteGrpc))
}

// Exercise Kong so a required flag cannot prevent a valid RPC from running.
func TestOrgFilter(t *testing.T) {
	parse := func(command string) error {
		t.Helper()
		parser, err := kong.New(&admin.CACmd{}, xctl.BoolPtrMapper)
		require.NoError(t, err)
		_, err = parser.Parse(strings.Fields(command))
		return err
	}
	for _, command := range []string{"profile list", "profile templates", "root list", "providers", "ceremony list", "cert list", "issuer list"} {
		require.NoError(t, parse(command), command)
		require.NoError(t, parse(command+" --org 5"), command)
	}
	for _, command := range []string{"profile list", "ceremony list", "providers"} {
		require.ErrorContains(t, parse(command+" --project 7"), "--org", command)
		require.NoError(t, parse(command+" --org 5 --project 7"), command)
	}
	for _, command := range []string{"profile delete 20", "profile register --template server", "policy set --approvals 2", "issuer archive 10"} {
		require.ErrorContains(t, parse(command), "--org", command)
	}
}
