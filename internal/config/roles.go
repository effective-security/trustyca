package config

import (
	"cmp"
	"maps"
	"slices"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/gserver/roles"
)

// emailClaim is the claim of a token with the address of the user
const emailClaim = "email"

// MapsEmails reports whether a login method gives roles by the email of a
// token: it is enabled, and its role claim is the email, which is the default
// of the listener (roles.New) too.
func MapsEmails(m *roles.JWTIdentityMap) bool {
	return m.Enabled && cmp.Or(m.RoleClaim, roles.DefaultRoleClaim) == emailClaim
}

// CheckRoles refuses an identity map that does not give the roles it lists: one
// with an identity under two roles of one method (checkOneRole), with an empty
// entry in a method that maps a claim of a token (checkNoEmptyEntry), or with
// an email that no token can have (checkRoleEmails), for the methods that map
// emails (MapsEmails). Nothing is corrected, since an entry grants a role: what
// the configuration says is what is granted. The methods are checked apart, as
// the listener keeps a map for each: an identity may have a role in several. A
// method that is not enabled is not checked, since the listener does not read
// it. A nil map is valid.
func CheckRoles(m *roles.IdentityMap) error {
	if m == nil {
		return nil
	}
	for _, method := range []struct {
		name    string
		enabled bool
		claims  bool
		emails  bool
		roles   map[string][]string
	}{
		{
			name:    "tls",
			enabled: m.TLS.Enabled,
			roles:   m.TLS.Roles,
		},
		{
			name:    "jwt",
			enabled: m.JWT.Enabled,
			claims:  true,
			emails:  MapsEmails(&m.JWT),
			roles:   m.JWT.Roles,
		},
		{
			name:    "jwt_dpop",
			enabled: m.DPoP.Enabled,
			claims:  true,
			emails:  MapsEmails(&m.DPoP),
			roles:   m.DPoP.Roles,
		},
		{
			name:    "aws",
			enabled: m.AWS.Enabled,
			roles:   m.AWS.Roles,
		},
	} {
		if !method.enabled {
			continue
		}
		if method.claims {
			err := checkNoEmptyEntry(method.name, method.roles)
			if err != nil {
				return err
			}
		}
		if method.emails {
			err := checkRoleEmails(method.name, method.roles)
			if err != nil {
				return err
			}
		}
		err := checkOneRole(method.name, method.roles)
		if err != nil {
			return err
		}
	}
	return nil
}

// checkNoEmptyEntry refuses an entry that is empty, such as an environment
// variable that is not set: it names no identity.
func checkNoEmptyEntry(method string, mapping map[string][]string) error {
	for _, role := range slices.Sorted(maps.Keys(mapping)) {
		if slices.Contains(mapping[role], "") {
			return errors.Errorf("identity_map.%s.roles.%s: an entry is empty and names no identity: set it or remove it",
				method, role)
		}
	}
	return nil
}

// checkRoleEmails refuses a role of an email that is not in the form of
// NormalEmail. The listener and the login compare the entry as it is
// written, so an operator would silently not be one.
func checkRoleEmails(method string, mapping map[string][]string) error {
	for _, role := range slices.Sorted(maps.Keys(mapping)) {
		for _, email := range mapping[role] {
			if email != NormalEmail(email) {
				return errors.Errorf("identity_map.%s.roles.%s: %q matches no address: write the email in lower case, without white space around it",
					method, role, email)
			}
		}
	}
	return nil
}

// checkOneRole refuses an identity under two roles of a method: the listener
// (roles.New) would give it either one, by the order of a map, which can differ
// from one start to the next. The identities are compared as they are written,
// which is how the listener finds the one of a caller. A role may list an
// identity twice.
func checkOneRole(method string, mapping map[string][]string) error {
	owners := map[string]string{}
	for _, role := range slices.Sorted(maps.Keys(mapping)) {
		for _, id := range mapping[role] {
			if owner, found := owners[id]; found && owner != role {
				return errors.Errorf("identity_map.%s.roles: %q is listed under %s and %s: list it under one role",
					method, id, owner, role)
			}
			owners[id] = role
		}
	}
	return nil
}
