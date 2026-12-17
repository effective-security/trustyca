package model

import (
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xdb"
)

// Column length limits of the CA tables
const (
	// MaxLenForLabel is the length of issuer and profile labels, and of the
	// key identifiers and serial numbers
	MaxLenForLabel = 64
	// MaxLenForName is the length of subject and issuer names, and of the
	// certificate label, locations and revocation text
	MaxLenForName = 260
	// MaxLenForSha256 is the length of a hex encoded SHA-256 thumbprint
	MaxLenForSha256 = 64
)

// validateTenancy checks the tenancy of a CA row: every row has an org; a
// zero project is the org scope.
func validateTenancy(orgID xdb.ID) error {
	if orgID.IsZero() {
		return errors.New("invalid org ID: required")
	}
	return nil
}

// validateLength checks that a required column value fits its length limit
func validateLength(name, val string, maxLen int, required bool) error {
	if required && val == "" {
		return errors.Errorf("invalid %s: required", name)
	}
	if len(val) > maxLen {
		return errors.Errorf("invalid %s length: %d", name, len(val))
	}
	return nil
}
