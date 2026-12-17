package clioutput_test

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"
	"testing"

	"github.com/effective-security/trustyca/internal/clioutput"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestReadCRL(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	der := []byte{0x30, 0x03, 0x02, 0x01, 0x05}
	crlPEM := string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
	write := func(name string, data []byte) string {
		path := filepath.Join(dir, name)
		require.NoError(t, os.WriteFile(path, data, 0600))
		return path
	}

	got, err := clioutput.ReadCRL(write("l1.crl.pem", []byte("\n"+crlPEM+"\n")))
	require.NoError(t, err)
	assert.Equal(t, strings.TrimSpace(crlPEM), got, "a PEM file is sent as it is, trimmed")
	got, err = clioutput.ReadCRL(write("l1.crl", der))
	require.NoError(t, err)
	assert.Equal(t, crlPEM, got, "a DER file is encoded")
	// the server refuses what is no CRL: any PEM is passed on
	two := crlPEM + crlPEM
	got, err = clioutput.ReadCRL(write("two.pem", []byte(two)))
	require.NoError(t, err)
	assert.Equal(t, strings.TrimSpace(two), got)

	_, err = clioutput.ReadCRL(filepath.Join(dir, "missing.crl"))
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.ErrorContains(t, err, "unable to read the CRL")
	for _, name := range []string{"notes.txt", "empty.crl"} {
		var data []byte
		if name == "notes.txt" {
			data = []byte("not a CRL")
		}
		path := write(name, data)
		_, err = clioutput.ReadCRL(path)
		assert.EqualError(t, err, "the file is not a CRL in PEM or DER: "+path)
	}
}
