package pbconv_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// writeProfile writes a profile file of a test folder
func writeProfile(t *testing.T, dir, name, content string) string {
	t.Helper()
	file := filepath.Join(dir, name)
	require.NoError(t, os.WriteFile(file, []byte(content), 0600))
	return file
}

func TestLoadProfile(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	file := writeProfile(t, dir, "server.yaml", `---
description: TLS server certificate
issuer_label: issuing
expiry: 2160h
backdate: 30m
usages:
  - signing
  - server auth
allowed_extensions:
  - 2.5.29.17
`)
	// the label is the file name, or the one given
	def, err := pbconv.LoadProfile(file, "")
	require.NoError(t, err)
	assert.Equal(t, "server", def.Label)
	assert.Equal(t, "issuing", def.IssuerLabel)
	assert.Equal(t, "TLS server certificate", def.Description)
	// a duration is stored as Go formats it
	assert.Equal(t, "2160h0m0s", def.Expiry)
	assert.Equal(t, "30m0s", def.Backdate)
	assert.Equal(t, []string{"signing", "server auth"}, def.Usages)
	assert.Equal(t, []string{"2.5.29.17"}, def.AllowedExtensions)
	assert.Empty(t, def.ID)
	assert.Empty(t, def.Template)
	def, err = pbconv.LoadProfile(file, "web")
	require.NoError(t, err)
	assert.Equal(t, "web", def.Label)

	// an extension given as typed content is stored as its DER value: a
	// definition carries nothing else
	typed := writeProfile(t, dir, "shaken.yml", `---
expiry: 8760h
usages:
  - digital signature
extensions:
  - id: 2.5.29.31
    content:
      - full_name:
          - uri: https://sti-pa.example.com/shaken/crl
        crl_issuer:
          - dirname: CN=STI-PA CRL,O=STI-PA,C=US
  - id: 1.2.3.4
    critical: true
    value: hex:0500
`)
	def, err = pbconv.LoadProfile(typed, "")
	require.NoError(t, err)
	assert.Equal(t, "shaken", def.Label)
	require.Len(t, def.Extensions, 2)
	assert.Equal(t, "2.5.29.31", def.Extensions[0].ID)
	assert.Regexp(t, `^base64:[A-Za-z0-9+/=]+$`, def.Extensions[0].Value)
	der, err := csr.X509Extension{Value: def.Extensions[0].Value}.GetValue()
	require.NoError(t, err)
	var points oid.CRLDistributionPoints
	require.NoError(t, points.UnmarshalDER(der))
	require.Len(t, points, 1)
	require.Len(t, points[0].FullName, 1)
	assert.Equal(t, "https://sti-pa.example.com/shaken/crl", points[0].FullName[0].URI)
	require.Len(t, points[0].CRLIssuer, 1)
	assert.Equal(t, "CN=STI-PA CRL,O=STI-PA,C=US", points[0].CRLIssuer[0].DirName)
	// a raw value is kept as it is written
	assert.Equal(t, "1.2.3.4", def.Extensions[1].ID)
	assert.True(t, def.Extensions[1].Critical)
	assert.Equal(t, "hex:0500", def.Extensions[1].Value)
	// the authority takes the definition
	_, err = pbconv.ProfileFromPb(def)
	require.NoError(t, err)

	// a file that is missing, is not YAML of a profile or does not validate
	_, err = pbconv.LoadProfile(filepath.Join(dir, "missing.yaml"), "")
	assert.ErrorContains(t, err, "unable to read profile missing")
	bad := writeProfile(t, dir, "bad.yaml", "usages: {a: b}\n")
	_, err = pbconv.LoadProfile(bad, "")
	assert.ErrorContains(t, err, "unable to read profile bad")
	invalid := writeProfile(t, dir, "invalid.yaml", "expiry: 24h\nusages:\n  - flying\n")
	_, err = pbconv.LoadProfile(invalid, "")
	require.Error(t, err)
	assert.ErrorContains(t, err, "profile invalid")
	empty := writeProfile(t, dir, "content.yaml", "expiry: 24h\nusages:\n  - signing\nextensions:\n  - id: 1.3.6.1.5.5.7.1.26\n    content: []\n")
	_, err = pbconv.LoadProfile(empty, "")
	assert.ErrorContains(t, err, "profile content")
}

func TestLoadProfiles(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	const profile = "expiry: 24h\nusages:\n  - signing\n"
	writeProfile(t, dir, "b.yml", profile)
	writeProfile(t, dir, "c.yaml", profile)
	writeProfile(t, dir, "a.yaml", profile)
	// what is not a profile file is not read
	writeProfile(t, dir, "README.md", "# not a profile")
	writeProfile(t, dir, "notes.txt", "usages: {")
	require.NoError(t, os.Mkdir(filepath.Join(dir, "sub.yaml.d"), 0700))

	defs, err := pbconv.LoadProfiles(dir, nil)
	require.NoError(t, err)
	labels := make([]string, 0, len(defs))
	for _, def := range defs {
		labels = append(labels, def.Label)
	}
	assert.Equal(t, []string{"a", "b", "c"}, labels, "one profile per file, in file name order")

	// one bad file fails the folder
	writeProfile(t, dir, "d.yaml", "usages: {a: b}\n")
	_, err = pbconv.LoadProfiles(dir, nil)
	assert.ErrorContains(t, err, "unable to read profile d")

	_, err = pbconv.LoadProfiles(t.TempDir(), nil)
	assert.ErrorContains(t, err, "no profile files in")
	_, err = pbconv.LoadProfiles(filepath.Join(dir, "missing"), nil)
	assert.ErrorContains(t, err, "no profile files in")
}
