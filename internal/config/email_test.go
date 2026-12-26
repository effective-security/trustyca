package config

import (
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
