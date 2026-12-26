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

// NormalEmail returns the one form in which the service compares an email
// address or the domain of one: in lower case, without the white space around
// it. The addresses of logins, tokens, users and invitations have it.
func NormalEmail(email string) string {
	return strings.ToLower(strings.TrimSpace(email))
}

// LoadOAuth2Clients returns the clients of the file of Auth.OAuth2Clients,
// with their emails and domains in the form of NormalEmail, however the file
// writes them: oauth2client.Provider compares them exactly with the address of
// a login. An empty file name has no clients.
func LoadOAuth2Clients(file string) (*oauth2client.Config, error) {
	cfg, err := oauth2client.LoadConfig(file)
	if err != nil {
		return nil, errors.WithMessage(err, "auth.oauth2_clients")
	}
	for i, client := range cfg.Clients {
		if client == nil {
			return nil, errors.Errorf("auth.oauth2_clients: client %d is empty", i)
		}
		for _, list := range [][]string{client.Emails, client.Domains} {
			for j, entry := range list {
				list[j] = NormalEmail(entry)
			}
		}
	}
	return cfg, nil
}

// CheckRoleEmails refuses an identity map that gives a role to an email
// no token can have: one that is empty or not in the form of NormalEmail. The
// listener and the login compare the entry as it is written, so an operator
// would silently not be one. The entry is refused and not corrected, since it
// grants a role: what the configuration says is what is granted. A login
// method that is disabled, or that maps another claim than the email, is not
// checked. A nil map is valid.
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
		if !method.cfg.Enabled || cmp.Or(method.cfg.RoleClaim, roles.DefaultRoleClaim) != "email" {
			continue
		}
		for _, role := range slices.Sorted(maps.Keys(method.cfg.Roles)) {
			for _, email := range method.cfg.Roles[role] {
				if email == "" || email != NormalEmail(email) {
					return errors.Errorf("identity_map.%s.roles.%s: %q matches no address: write the email in lower case, without white space around it",
						method.name, role, email)
				}
			}
		}
	}
	return nil
}
