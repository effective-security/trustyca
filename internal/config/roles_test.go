package config

import (
	"testing"

	"github.com/effective-security/porto/gserver/roles"
	"github.com/stretchr/testify/assert"
)

const (
	adminRole = "trustyca-admin"
	peerRole  = "trustyca-peer"
	raRole    = "trustyca-ra"
	userRole  = "user"

	// noAddress and emptyEntry end the errors of an entry
	noAddress  = " matches no address: write the email in lower case, without white space around it"
	emptyEntry = ": an entry is empty and names no identity: set it or remove it"
)

// TestCheckRoles_Emails covers the entries of the token methods that map the
// email claim, which is the default: an address is in the form of NormalEmail
// and under one role of a method. A method that maps another claim or is not
// enabled has no such rule.
func TestCheckRoles_Emails(t *testing.T) {
	t.Parallel()

	mapping := func(claim string, emails ...string) roles.JWTIdentityMap {
		return roles.JWTIdentityMap{
			Enabled:   true,
			RoleClaim: claim,
			Roles: map[string][]string{
				userRole:  {"user@example.com"},
				adminRole: emails,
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
			err: `identity_map.jwt.roles."trustyca-admin": "Alice@example.com"` + noAddress,
		},
		{
			// the email is the claim of a mapping that names none
			name: "jwt_dpop",
			m: &roles.IdentityMap{
				DPoP: mapping("", "alice@Example.com"),
			},
			err: `identity_map.jwt_dpop.roles."trustyca-admin": "alice@Example.com"` + noAddress,
		},
		{
			name: "white_space",
			m: &roles.IdentityMap{
				DPoP: mapping("", "alice@example.com "),
			},
			err: `identity_map.jwt_dpop.roles."trustyca-admin": "alice@example.com "` + noAddress,
		},
		{
			// an environment variable that is not set
			name: "empty_entry",
			m: &roles.IdentityMap{
				DPoP: mapping("", ""),
			},
			err: `identity_map.jwt_dpop.roles."trustyca-admin"` + emptyEntry,
		},
		{
			name: "two_roles",
			m: &roles.IdentityMap{
				DPoP: mapping("", "alice@example.com", "user@example.com"),
			},
			err: `identity_map.jwt_dpop.roles: "user@example.com" is listed under "trustyca-admin" and "user": list it under one role`,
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
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := CheckRoles(tc.m)
			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.err)
			}
		})
	}
}

// TestCheckRoles_Identities covers an identity under two roles of each method,
// as the listener reads the methods: apart, only when enabled, and an identity
// as it is written. The error names the roles in their order. It covers an
// empty entry of the methods that map a claim too.
func TestCheckRoles_Identities(t *testing.T) {
	t.Parallel()

	const (
		peer     = "spiffe://trustyca/peer"
		arn      = "arn:aws:iam::123456789012:user/ci"
		awsUser  = "123456789012:user/ci"
		subject  = "GitHubUser"
		subClaim = "sub"
		refused  = ` is listed under "trustyca-peer" and "trustyca-ra": list it under one role`
	)
	// two is a mapping with the identity under two roles
	two := func(id string) map[string][]string {
		return map[string][]string{
			raRole:   {"other", id},
			peerRole: {id},
			userRole: nil,
		}
	}
	jwt := func(mapping map[string][]string) roles.JWTIdentityMap {
		return roles.JWTIdentityMap{
			Enabled:   true,
			RoleClaim: subClaim,
			Roles:     mapping,
		}
	}
	tls := func(mapping map[string][]string) roles.GenericIdentityMap {
		return roles.GenericIdentityMap{
			Enabled: true,
			Roles:   mapping,
		}
	}
	aws := func(mapping map[string][]string) roles.AWSIdentityMap {
		return roles.AWSIdentityMap{
			Enabled: true,
			Roles:   mapping,
		}
	}

	for _, tc := range []struct {
		name string
		m    roles.IdentityMap
		err  string
	}{
		{
			name: "tls",
			m:    roles.IdentityMap{TLS: tls(two(peer))},
			err:  `identity_map.tls.roles: "spiffe://trustyca/peer"` + refused,
		},
		{
			name: "jwt",
			m:    roles.IdentityMap{JWT: jwt(two(subject))},
			err:  `identity_map.jwt.roles: "GitHubUser"` + refused,
		},
		{
			name: "jwt_dpop",
			m:    roles.IdentityMap{DPoP: jwt(two(subject))},
			err:  `identity_map.jwt_dpop.roles: "GitHubUser"` + refused,
		},
		{
			name: "aws",
			m:    roles.IdentityMap{AWS: aws(two(arn))},
			err:  `identity_map.aws.roles: "arn:aws:iam::123456789012:user/ci"` + refused,
		},
		{
			name: "role_without_a_name",
			m: roles.IdentityMap{
				TLS: tls(map[string][]string{
					"":     {peer},
					raRole: {peer},
				}),
			},
			err: `identity_map.tls.roles: "spiffe://trustyca/peer" is listed under "" and "trustyca-ra": list it under one role`,
		},
		{
			name: "one_identity_in_each_method",
			m: roles.IdentityMap{
				TLS:  tls(map[string][]string{peerRole: {subject}}),
				JWT:  jwt(map[string][]string{raRole: {subject}}),
				DPoP: jwt(map[string][]string{adminRole: {subject}}),
				AWS:  aws(map[string][]string{userRole: {subject}}),
			},
		},
		{
			name: "twice_in_one_role",
			m: roles.IdentityMap{
				TLS:  tls(map[string][]string{peerRole: {peer, peer}}),
				JWT:  jwt(map[string][]string{peerRole: {subject, subject}}),
				DPoP: jwt(map[string][]string{peerRole: {subject, subject}}),
				AWS:  aws(map[string][]string{peerRole: {arn, arn}}),
			},
		},
		{
			name: "disabled",
			m: roles.IdentityMap{
				TLS: roles.GenericIdentityMap{
					Roles: two(peer),
				},
				JWT: roles.JWTIdentityMap{
					RoleClaim: subClaim,
					Roles:     two(subject),
				},
				DPoP: roles.JWTIdentityMap{
					RoleClaim: subClaim,
					Roles:     two(subject),
				},
				AWS: roles.AWSIdentityMap{
					Roles: two(arn),
				},
			},
		},
		{
			name: "no_roles",
			m: roles.IdentityMap{
				TLS:  tls(nil),
				JWT:  jwt(nil),
				DPoP: jwt(nil),
				AWS:  aws(nil),
			},
		},
		{
			name: "empty_entry_jwt",
			m: roles.IdentityMap{
				JWT: jwt(map[string][]string{peerRole: {subject, ""}}),
			},
			err: `identity_map.jwt.roles."trustyca-peer"` + emptyEntry,
		},
		{
			name: "empty_entry_jwt_dpop",
			m: roles.IdentityMap{
				DPoP: jwt(map[string][]string{peerRole: {""}}),
			},
			err: `identity_map.jwt_dpop.roles."trustyca-peer"` + emptyEntry,
		},
		{
			// the entry is refused before the two roles that list it
			name: "empty_entry_under_two_roles",
			m:    roles.IdentityMap{JWT: jwt(two(""))},
			err:  `identity_map.jwt.roles."trustyca-peer"` + emptyEntry,
		},
		{
			name: "empty_entry_disabled",
			m: roles.IdentityMap{
				JWT: roles.JWTIdentityMap{
					RoleClaim: subClaim,
					Roles:     map[string][]string{peerRole: {""}},
				},
			},
		},
		{
			// only the methods that map a claim are checked for it
			name: "empty_entry_tls_aws",
			m: roles.IdentityMap{
				TLS: tls(map[string][]string{peerRole: {""}}),
				AWS: aws(map[string][]string{peerRole: {""}}),
			},
		},
		{
			// the white space of another claim is not a matter of form
			name: "white_space",
			m: roles.IdentityMap{
				JWT: jwt(map[string][]string{peerRole: {" ", subject + " "}}),
			},
		},
		{
			// the listener does not take them for one identity
			name: "other_spelling",
			m: roles.IdentityMap{
				TLS: tls(map[string][]string{
					peerRole: {peer},
					raRole:   {"spiffe://trustyca/Peer", peer + " "},
				}),
				JWT: jwt(map[string][]string{
					peerRole: {subject},
					raRole:   {"githubuser"},
				}),
			},
		},
		{
			// the listener looks for the short form first, whatever the order
			name: "two_forms_of_an_aws_identity",
			m: roles.IdentityMap{
				AWS: aws(map[string][]string{
					peerRole: {arn},
					raRole:   {awsUser},
				}),
			},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			err := CheckRoles(&tc.m)
			if tc.err == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.err)
			}
		})
	}
}

// TestCheckRoleEmails_Empty covers the rule of an email by itself: CheckRoles
// reports an empty entry before it
func TestCheckRoleEmails_Empty(t *testing.T) {
	t.Parallel()

	mapping := map[string][]string{adminRole: {""}}
	err := checkRoleEmails("jwt", []string{adminRole}, mapping)
	assert.EqualError(t, err, `identity_map.jwt.roles."trustyca-admin": ""`+noAddress)
}
