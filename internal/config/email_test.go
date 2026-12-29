package config

import (
	"fmt"
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestNormalEmail(t *testing.T) {
	t.Parallel()

	for email, exp := range map[string]string{
		"":                       "",
		"alice@example.com":      "alice@example.com",
		"Alice@Example.COM":      "alice@example.com",
		" \tAlice@example.com\n": "alice@example.com",
		"Example.com":            "example.com",
	} {
		assert.Equal(t, exp, NormalEmail(email), "%q", email)
	}
}

// TestLoadOAuth2Clients_Path covers the name of the file: one that cannot be
// a path is refused before it is read, with an error that has the setting
// and not the value, and a file that is not there is the error of the
// operating system without the name, which can be one line of the content
func TestLoadOAuth2Clients_Path(t *testing.T) {
	t.Parallel()
	const token = "t0ken-s3cret"

	_, err := LoadOAuth2Clients("clients:\n  - client_secret: " + token + "\n")
	require.EqualError(t, err, "auth.oauth2_clients: a path is expected, not the content of a file: the value has a line break or another control character")
	assert.NotContains(t, fmt.Sprintf("%+v", err), token)

	missing := filepath.Join(t.TempDir(), "missing.yaml")
	_, err = LoadOAuth2Clients(missing)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.EqualError(t, err, "auth.oauth2_clients: unable to read file: no such file or directory")

	_, err = LoadOAuth2Clients(`{"clients":[{"client_secret":"` + token + `"}]}`)
	require.ErrorIs(t, err, os.ErrNotExist)
	assert.EqualError(t, err, "auth.oauth2_clients: unable to read file: no such file or directory")
	assert.NotContains(t, fmt.Sprintf("%+v", err), token)

	cfg, err := LoadOAuth2Clients("")
	require.NoError(t, err)
	assert.Empty(t, cfg.Clients)
}

// TestLoadOAuth2Clients_ProviderID covers a client whose provider is not an
// identity provider of the API by its name in lower case: no login would
// select it, and the routes of a login would answer its addresses differently
func TestLoadOAuth2Clients_ProviderID(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name string
		id   string
		err  string
	}{
		{name: "google", id: "google"},
		{name: "local", id: "local"},
		{name: "unknown", id: "okta", err: `auth.oauth2_clients: client 0: provider_id "okta" is not one of github, gitlab, google, local`},
		{name: "upper case", id: "Google", err: `auth.oauth2_clients: client 0: provider_id "Google" is not one of github, gitlab, google, local`},
		{name: "number", id: "1", err: `auth.oauth2_clients: client 0: provider_id "1" is not one of github, gitlab, google, local`},
		{name: "undefined", id: "undefined", err: `auth.oauth2_clients: client 0: provider_id "undefined" is not one of github, gitlab, google, local`},
		{name: "empty", id: "", err: `auth.oauth2_clients: client 0: provider_id "" is not one of github, gitlab, google, local`},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			file := filepath.Join(t.TempDir(), "oauth2_clients.yaml")
			clients := fmt.Sprintf("clients:\n  - provider_id: %q\n    disabled: true\n", tc.id)
			require.NoError(t, os.WriteFile(file, []byte(clients), 0600))

			_, err := LoadOAuth2Clients(file)
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				return
			}
			require.NoError(t, err)
		})
	}
}

// TestLoadOAuth2Clients_Duplicate covers two clients that list one entry,
// however each writes it: the error names the entry and the clients
func TestLoadOAuth2Clients_Duplicate(t *testing.T) {
	t.Parallel()

	for _, tc := range []struct {
		name    string
		clients string
		err     string
	}{
		{
			name: "domain",
			clients: `
clients:
  - provider_id: google
    domains: [Example.com]
  - provider_id: github
    domains: [other.example.com, example.com]
`,
			err: `auth.oauth2_clients: domain "example.com" is listed by the clients "google" and "github": list it in one client`,
		},
		{
			name: "email",
			clients: `
clients:
  - provider_id: google
    emails: [alice@example.com]
  - provider_id: github
    emails: [Alice@Example.com]
`,
			err: `auth.oauth2_clients: email "alice@example.com" is listed by the clients "google" and "github": list it in one client`,
		},
		{
			name: "one_client",
			clients: `
clients:
  - provider_id: google
    domains: [Example.com, example.com]
    emails: [alice@example.com]
`,
		},
		{
			// a disabled client is not registered
			name: "disabled",
			clients: `
clients:
  - provider_id: google
    disabled: true
    domains: [example.com]
  - provider_id: github
    domains: [example.com]
`,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			file := filepath.Join(t.TempDir(), "oauth2_clients.yaml")
			require.NoError(t, os.WriteFile(file, []byte(tc.clients), 0600))

			cfg, err := LoadOAuth2Clients(file)
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			_, err = oauth2client.NewProvider(cfg)
			assert.NoError(t, err)
		})
	}
}
