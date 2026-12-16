package ca

import "github.com/cockroachdb/errors"

// Errors of the issuer and profile resolution. They are returned wrapped
// with a stack, so compare them with errors.Is; the service maps them to its
// status codes.
var (
	// ErrProfileNotFound is returned when the scope has no active profile
	// with the label, in the project or in the org
	ErrProfileNotFound = errors.New("profile not found")
	// ErrIssuerNotFound is returned when the scope has no issuer with the
	// label, in the project or in the org
	ErrIssuerNotFound = errors.New("issuer not found")
	// ErrIssuerNotActive is returned when the issuer exists but does not
	// sign: it is Pending, Archived or Destroyed
	ErrIssuerNotActive = errors.New("issuer is not active")
	// ErrIssuerLabelRequired is returned when the profile binds to any
	// issuer and the request names none
	ErrIssuerLabelRequired = errors.New("issuer label is required")
	// ErrIssuerMismatch is returned when the request names an issuer other
	// than the one the profile binds to
	ErrIssuerMismatch = errors.New("issuer does not match the profile")
	// ErrProfileNotAllowed is returned when a profile bound to any issuer is
	// not listed in the AllowedProfiles of the issuer
	ErrProfileNotAllowed = errors.New("issuer does not allow the profile")
	// ErrIssuerExpired is returned when the certificate of the issuer is no
	// longer valid, so it signs no CRL
	ErrIssuerExpired = errors.New("issuer certificate has expired")
	// ErrSoftwareKeysDisabled is returned by Keys when a key that no crypto
	// provider holds (a key the inmem provider generates, a PEM key of an
	// import or of a bootstrap key file) is refused: the configuration
	// allows keys of the crypto providers only (ca.allow_software_keys)
	ErrSoftwareKeysDisabled = errors.New("software keys are not allowed: use a key of a crypto provider")
	// ErrKeyNotInScope is returned by Keys when an org imports an issuer with
	// the URI of a key that its provider does not have, or whose label is not
	// of the org and the project of the issuer (KeyLabel)
	ErrKeyNotInScope = errors.New("key not found in the scope of the issuer")
	// ErrOCSPSignerRequired is returned by Keys when an issuer sets an OcspURL
	// without a DelegatedOcspProfile: the key of an issuer signs no OCSP
	// response (CheckOCSPSigner)
	ErrOCSPSignerRequired = errors.New("an issuer with an OCSP URL needs a delegated responder: set DelegatedOcspProfile or remove OcspURL")
)
