package config

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/porto/gserver/roles"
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

func TestCheckRoleEmails(t *testing.T) {
	t.Parallel()

	const (
		role    = "trustyca-admin"
		refused = " matches no address: write the email in lower case, without white space around it"
	)
	mapping := func(claim string, emails ...string) roles.JWTIdentityMap {
		return roles.JWTIdentityMap{
			Enabled:   true,
			RoleClaim: claim,
			Roles: map[string][]string{
				"user": {"user@example.com"},
				role:   emails,
			},
		}
	}
	disabled := mapping("", "Alice@example.com")
	disabled.Enabled = false

	for _, tc := range []struct {
		name string
		m    *roles.IdentityMap
		err  string
	}{
		{
			name: "nil",
		},
		{
			name: "empty",
			m:    &roles.IdentityMap{},
		},
		{
			// one address may have a role in each login method
			name: "lower_case",
			m: &roles.IdentityMap{
				JWT:  mapping("", "alice@example.com"),
				DPoP: mapping("email", "bob@example.com", "alice@example.com"),
			},
		},
		{
			name: "jwt",
			m: &roles.IdentityMap{
				JWT: mapping("email", "bob@example.com", "Alice@example.com"),
			},
			err: `identity_map.jwt.roles.trustyca-admin: "Alice@example.com"` + refused,
		},
		{
			// the email is the claim of a mapping that names none
			name: "jwt_dpop",
			m: &roles.IdentityMap{
				DPoP: mapping("", "alice@Example.com"),
			},
			err: `identity_map.jwt_dpop.roles.trustyca-admin: "alice@Example.com"` + refused,
		},
		{
			name: "white_space",
			m: &roles.IdentityMap{
				DPoP: mapping("", "alice@example.com "),
			},
			err: `identity_map.jwt_dpop.roles.trustyca-admin: "alice@example.com "` + refused,
		},
		{
			// an environment variable that is not set
			name: "no_address",
			m: &roles.IdentityMap{
				DPoP: mapping("", ""),
			},
			err: `identity_map.jwt_dpop.roles.trustyca-admin: ""` + refused,
		},
		{
			name: "two_roles",
			m: &roles.IdentityMap{
				DPoP: mapping("", "alice@example.com", "user@example.com"),
			},
			err: `identity_map.jwt_dpop.roles: "user@example.com" is listed under trustyca-admin and user: list it under one role`,
		},
		{
			name: "twice_in_one_role",
			m: &roles.IdentityMap{
				DPoP: mapping("", "alice@example.com", "alice@example.com"),
			},
		},
		{
			name: "other_claim",
			m: &roles.IdentityMap{
				DPoP: mapping("sub", "GitHubUser"),
			},
		},
		{
			name: "disabled",
			m: &roles.IdentityMap{
				DPoP: disabled,
			},
		},
		{
			name: "certificate",
			m: &roles.IdentityMap{
				TLS: roles.GenericIdentityMap{
					Enabled: true,
					Roles: map[string][]string{
						role: {"spiffe://trustyca/Admin"},
					},
				},
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := CheckRoleEmails(tc.m)
			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.err)
			}
		})
	}
}
