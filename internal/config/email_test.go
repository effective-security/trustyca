package config

import (
	"testing"

	"github.com/effective-security/porto/gserver/roles"
	"github.com/stretchr/testify/assert"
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
		{"nil", nil, ""},
		{"empty", &roles.IdentityMap{}, ""},
		{"lower_case", &roles.IdentityMap{JWT: mapping("", "alice@example.com"), DPoP: mapping("email", "bob@example.com")}, ""},
		{"jwt", &roles.IdentityMap{JWT: mapping("email", "bob@example.com", "Alice@example.com")},
			`identity_map.jwt.roles.trustyca-admin: "Alice@example.com"` + refused},
		// the email is the claim of a mapping that names none
		{"jwt_dpop", &roles.IdentityMap{DPoP: mapping("", "alice@Example.com")},
			`identity_map.jwt_dpop.roles.trustyca-admin: "alice@Example.com"` + refused},
		{"white_space", &roles.IdentityMap{DPoP: mapping("", "alice@example.com ")},
			`identity_map.jwt_dpop.roles.trustyca-admin: "alice@example.com "` + refused},
		// an environment variable that is not set
		{"no_address", &roles.IdentityMap{DPoP: mapping("", "")},
			`identity_map.jwt_dpop.roles.trustyca-admin: ""` + refused},
		{"other_claim", &roles.IdentityMap{DPoP: mapping("sub", "GitHubUser")}, ""},
		{"disabled", &roles.IdentityMap{DPoP: disabled}, ""},
		{"certificate", &roles.IdentityMap{TLS: roles.GenericIdentityMap{
			Enabled: true,
			Roles: map[string][]string{
				role: {"spiffe://trustyca/Admin"},
			},
		}}, ""},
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
