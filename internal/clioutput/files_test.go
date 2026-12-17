package clioutput_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/trustyca/internal/clioutput"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReserve(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	cert := filepath.Join(dir, "cert.pem")
	chain := filepath.Join(dir, "chain.pem")
	root := filepath.Join(dir, "root.pem")
	_, err := clioutput.Reserve(cert, chain, dir+"/./cert.pem")
	require.ErrorContains(t, err, "file exists and is not replaced")
	assert.NoFileExists(t, cert)
	assert.NoFileExists(t, chain)

	_, err = clioutput.Reserve(cert, filepath.Join(dir, "missing", "file"))
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.NoFileExists(t, cert)

	files, err := clioutput.Reserve(cert, chain, root)
	require.NoError(t, err)
	_, err = clioutput.Reserve(cert)
	assert.EqualError(t, err, "file exists and is not replaced: "+cert)
	require.NoError(t, files.Write("leaf", "", "root\n"))
	var cleanup error
	files.Release(&cleanup)
	require.NoError(t, cleanup)
	for path, want := range map[string]string{
		cert:  "leaf\n",
		chain: "",
		root:  "root\n",
	} {
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, want, string(got))
	}
}
