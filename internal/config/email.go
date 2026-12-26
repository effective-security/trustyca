package config

import (
	"cmp"
	"maps"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver/roles"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
)

// emailClaim is the claim of a token with the address of the user
const emailClaim = "email"

// NormalEmail returns the one form in which the service compares an email
// address or the domain of one: in lower case, without the white space around
// it. A login by email takes its address to it. The addresses of tokens, users
// and invitations are in lower case; one that comes from an identity provider
// is not trimmed.
func NormalEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// LoadOAuth2Clients returns the clients of the file of Auth.OAuth2Clients,
// with their emails and domains in the form of NormalEmail, however the file
// writes them: oauth2client.Provider compares them exactly with the address of
// a login. Two enabled clients that list one entry, in whatever spelling, are an
// error. An empty file name has no clients.
func LoadOAuth2Clients(file string) (*oauth2client.Config, error) {
	cfg, err := oauth2client.LoadConfig(file)
	if err != nil {
		return nil, errors.WithMessage(err, "auth.oauth2_clients")
	}
	emails := map[string]*oauth2client.ClientConfig{}
	domains := map[string]*oauth2client.ClientConfig{}
	for i, client := range cfg.Clients {
		if client == nil {
			return nil, errors.Errorf("auth.oauth2_clients: client %d is empty", i)
		}
		for _, list := range []struct {
			kind    string
			entries []string
			owners  map[string]*oauth2client.ClientConfig
		}{
			{"email", client.Emails, emails},
			{"domain", client.Domains, domains},
		} {
			for j, entry := range list.entries {
				entry = NormalEmail(entry)
				list.entries[j] = entry
				if client.Disabled {
					continue
				}
				if owner := list.owners[entry]; owner != nil && owner != client {
					return nil, errors.Errorf("auth.oauth2_clients: %s %q is listed by the clients %q and %q: list it in one client",
						list.kind, entry, owner.ProviderID, client.ProviderID)
				}
				list.owners[entry] = client
			}
		}
	}
	return cfg, nil
}

// MapsEmails reports whether a login method gives roles by the email of a
// token: it is enabled, and its role claim is the email, which is the default
// of the listener (roles.New) too.
func MapsEmails(m *roles.JWTIdentityMap) bool {
	return m.Enabled && cmp.Or(m.RoleClaim, roles.DefaultRoleClaim) == emailClaim
}

// CheckRoleEmails refuses an identity map that gives a role to an email
// no token can have: one that is empty or not in the form of NormalEmail. The
// listener and the login compare the entry as it is written, so an operator
// would silently not be one. The entry is refused and not corrected, since it
// grants a role: what the configuration says is what is granted. An email under
// two roles of one login method is refused as well: the listener would give it
// either one, by chance. A login method that does not map emails (MapsEmails)
// is not checked. A nil map is valid.
func CheckRoleEmails(m *roles.IdentityMap) error {
	if m == nil {
		return nil
	}
	for _, method := range []struct {
		name string
		cfg  *roles.JWTIdentityMap
	}{
		{"jwt", &m.JWT},
		{"jwt_dpop", &m.DPoP},
	} {
		if !MapsEmails(method.cfg) {
			continue
		}
		mapped := map[string]string{}
		for _, role := range slices.Sorted(maps.Keys(method.cfg.Roles)) {
			for _, email := range method.cfg.Roles[role] {
				if email == "" || email != NormalEmail(email) {
					return errors.Errorf("identity_map.%s.roles.%s: %q matches no address: write the email in lower case, without white space around it",
						method.name, role, email)
				}
				if other, found := mapped[email]; found && other != role {
					return errors.Errorf("identity_map.%s.roles: %q is listed under %s and %s: list it under one role",
						method.name, email, other, role)
				}
				mapped[email] = role
			}
		}
	}
	return nil
}
