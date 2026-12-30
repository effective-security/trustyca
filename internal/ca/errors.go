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
	// ErrIssuerNotActive is returned when the issuer exists but its status
	// does not allow what it is asked for: it does not sign when it is
	// Pending, Archived, Destroyed or External, and it publishes no CRL and
	// answers no OCSP request unless it is Active or Archived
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
	// ErrIssuerNoCRLSign is returned when a CRL is asked of an issuer whose
	// certificate has no cRLSign key usage: it publishes none, because
	// another party does (the policy administrator of a STIR/SHAKEN
	// authority)
	ErrIssuerNoCRLSign = errors.New("issuer does not sign CRLs")
	// ErrIssuerExpired is returned when the certificate of the issuer is no
	// longer valid, so it signs no CRL
	ErrIssuerExpired = errors.New("issuer certificate has expired")
	// ErrInvalidIssuerRequest is what errors.Is reports for an error of a
	// check of this package that the request of an issuer or of a subordinate
	// CA causes, or the choice of the profile: a field or a key
	// specification that is not valid, a request that does not parse or is
	// not signed by its key, a profile that is not a CA profile, a chain
	// without room for a subordinate. It is also the one of the row of a
	// certificate that the model refuses before the certificate is signed
	// (CertificateRecord.PreviewRow): what the request of a certificate
	// makes of a row that the database does not store. Such an error keeps
	// its own message (issuerRequestError). What the authority refuses when
	// it signs is csr.ErrInvalidRequest of xpki.
	ErrInvalidIssuerRequest = errors.New("invalid issuer request")
	// ErrRequestDigest is returned by SignSubordinate when the SHA-256 of
	// the request is not the one the caller expects: the request is not the
	// one the people of the subordinate tier made
	ErrRequestDigest = errors.New("the SHA-256 of the request does not match")
	// ErrSoftwareKeysDisabled is returned by Keys when a key that no crypto
	// provider holds (a key the inmem provider generates or the PEM key of
	// an import) is refused: the configuration allows keys of the crypto
	// providers only (ca.allow_software_keys)
	ErrSoftwareKeysDisabled = errors.New("software keys are not allowed: use a key of a crypto provider")
	// ErrKeyNotInScope is returned by Keys when an org imports an issuer with
	// the URI of a key that its provider does not have, whose label is not
	// of the org and the project of the issuer (KeyLabel), or whose provider
	// does not admit the org or the authority type
	ErrKeyNotInScope = errors.New("key not found in the scope of the issuer")
	// ErrTemplateNotFound is returned by Catalog when the profile catalog
	// has no template with the name
	ErrTemplateNotFound = errors.New("profile template not found")
	// ErrKeyProviderNotFound is returned by Keys when no key provider has the
	// name, or none admits the org and takes the authority type
	// (KeyProvider.Admits): a provider of others is not told from one that
	// does not exist
	ErrKeyProviderNotFound = errors.New("key provider not found")
	// ErrOrgKeyProvidersDisabled is returned by OrgKeyProviders when the
	// deployment does not take key providers of orgs
	// (ca.org_key_providers.enabled)
	ErrOrgKeyProvidersDisabled = errors.New("the server does not take key providers of orgs")
	// ErrKeyProviderNotActive is returned when an org uses a key provider of
	// its own whose credentials were not verified
	ErrKeyProviderNotActive = errors.New("the key provider is not verified")
	// ErrKeyProviderOpen is returned for a new issuer in a key provider of
	// the org whose role was last found to be assumed without its external ID
	// or with another one (KeyProviderChecker)
	ErrKeyProviderOpen = errors.New("the role of the key provider does not require its exact external ID")
	// ErrKeyProviderDenied is returned for a new issuer in a key provider of
	// the org whose role the service could not assume when it was last checked
	// (KeyProviderChecker)
	ErrKeyProviderDenied = errors.New("the service cannot assume the role of the key provider")
	// ErrKeyProviderRoleOff is returned for a new issuer in a key provider of
	// the org with a role, when the deployment has no AWS principal: its role
	// is not checked any more (KeyProviderChecker)
	ErrKeyProviderRoleOff = errors.New("the server takes no role of AWS")
	// ErrInvalidKeyProvider is what a key provider of an org is refused with
	// for its settings or for the form of its credentials, before any
	// request to its cloud
	ErrInvalidKeyProvider = errors.New("invalid key provider")
	// ErrKeyProviderAccess is what the credentials of a key provider of an
	// org are refused with when its cloud account does not take them, takes
	// them without the external ID, or does not give the key of an issuer
	ErrKeyProviderAccess = errors.New("the credentials of the key provider are not accepted")
	// ErrKeyUnavailable is what errors.Is reports for a failure to load a key
	// that is not of the request: its key provider, or the data protection
	// provider, did not give it. Such an error keeps the message of its cause
	// (keyError), which can have details of the provider: it is for the log,
	// not for the caller (IsProviderError).
	ErrKeyUnavailable = errors.New("the key is not available")
	// ErrKeyNotOfCertificate is returned when the key that the row of an
	// issuer references is not the key of its certificate: the reference came
	// to name another key (an alias that was moved, a new version of a key
	// that the reference does not pin), or the row was changed. Such an issuer
	// is not built: it signs no certificate, no CRL and no OCSP response,
	// until its row names the key of its certificate again.
	ErrKeyNotOfCertificate = errors.New("the key of the issuer is not the key of its certificate")
	// ErrRootNotSelfSigned is returned by Keys when the root of the chain of
	// an issuer certificate does not sign itself: the verification of a
	// chain takes the root the caller names as given, so only a root whose
	// own key signed it is known to come from the holder of that key
	ErrRootNotSelfSigned = errors.New("the root of the chain is not a self-signed CA certificate")
	// ErrKeyURIWithPIN is returned by Keys when the URI of an imported key
	// carries a PIN (pin-value or pin-source): the URI is stored with the
	// issuer and shown to its org, and the provider of the key has its own
	// credentials
	ErrKeyURIWithPIN = errors.New("the key URI must not carry a PIN")
	// ErrOCSPSignerRequired is returned by Keys when an issuer sets an OcspURL
	// without a DelegatedOcspProfile: the key of an issuer signs no OCSP
	// response (CheckOCSPSigner)
	ErrOCSPSignerRequired = errors.New("an issuer with an OCSP URL needs a delegated responder: set DelegatedOcspProfile or remove OcspURL")
	// ErrRegistryClosed is returned by the lookups of a Registry after its
	// Close: the process is shutting down, or the owner of the registry
	// replaced it
	ErrRegistryClosed = errors.New("registry is closed")
	// ErrOrgKeyProvidersClosed is returned by OrgKeyProviders after its
	// Close, which the Close of its registry runs, for what would load a
	// key provider of an org or find one in memory
	ErrOrgKeyProvidersClosed = errors.New("the key providers of orgs are closed")
	// ErrCloseTimeout is returned by OrgKeyProviders.Close, and so by
	// Registry.Close, for a key provider whose Close did not return within
	// the limit (OrgKeyProvidersConfig.CloseTimeout), or that was still
	// being loaded then: it is left behind, so that the process ends
	ErrCloseTimeout = errors.New("the close did not end in time")
	// ErrURLNotAllowed is returned by IssuerURLs.Check when the settings of
	// an issuer name an address that is not one of the URL templates the
	// deployment allows for it (ca.issuer_urls); the error names the field
	ErrURLNotAllowed = errors.New("the URL is not one of the URL templates the server allows")
)

// Errors of the CRL an org imports for an upstream CA (UpstreamCrl)
var (
	// ErrInvalidCrl is what errors.Is reports for an error the imported CRL
	// causes: a text that is no CRL, a CRL of another CA, one that is not
	// complete or not current. Such an error keeps its own message
	// (crlError).
	ErrInvalidCrl = errors.New("invalid CRL")
	// ErrCrlNotNewer is what errors.Is reports when the imported CRL is not
	// newer than the one the deployment serves for the CA: the CRL of a CA
	// only moves forward. Such an error says what is not newer (crlError).
	ErrCrlNotNewer = errors.New("the CRL is not newer than the stored one")
)

// crlError is an error an imported CRL causes. It has its own message and
// is its kind, ErrInvalidCrl or ErrCrlNotNewer, for errors.Is.
type crlError struct {
	kind  error
	cause error
}

// Error returns the message of the cause
func (e *crlError) Error() string {
	return e.cause.Error()
}

// Unwrap returns the cause
func (e *crlError) Unwrap() error {
	return e.cause
}

// Is reports whether the target is the kind of the error
func (e *crlError) Is(target error) bool {
	return target == e.kind
}

// invalidCrl returns an error of an imported CRL
func invalidCrl(format string, args ...any) error {
	return &crlError{
		kind:  ErrInvalidCrl,
		cause: errors.Errorf(format, args...),
	}
}

// crlNotNewer returns the error of an imported CRL that is not newer than
// the stored one: the message of ErrCrlNotNewer, then what is not newer
func crlNotNewer(format string, args ...any) error {
	return &crlError{
		kind:  ErrCrlNotNewer,
		cause: errors.Errorf(ErrCrlNotNewer.Error()+": "+format, args...),
	}
}

// keyError is a failure to load a key. It has the message of its cause and is
// ErrKeyUnavailable for errors.Is.
type keyError struct {
	cause error
}

// Error returns the message of the cause
func (e *keyError) Error() string {
	return e.cause.Error()
}

// Unwrap returns the cause
func (e *keyError) Unwrap() error {
	return e.cause
}

// Is reports whether the target is ErrKeyUnavailable
func (e *keyError) Is(target error) bool {
	return target == ErrKeyUnavailable
}

// noProviderError is a provider of a key that this deployment does not have.
// It has the message of its cause and is ErrKeyProviderNotFound for errors.Is.
type noProviderError struct {
	cause error
}

// Error returns the message of the cause
func (e *noProviderError) Error() string {
	return e.cause.Error()
}

// Unwrap returns the cause
func (e *noProviderError) Unwrap() error {
	return e.cause
}

// Is reports whether the target is ErrKeyProviderNotFound
func (e *noProviderError) Is(target error) bool {
	return target == ErrKeyProviderNotFound
}

// IsProviderError reports whether the error is a failure of a key provider: a
// key that did not load (ErrKeyUnavailable), an answer of a cloud to a
// request to make a key or to sign, or a registry or key providers of orgs
// that are closed (ErrRegistryClosed, ErrOrgKeyProvidersClosed), which give
// no key any more. The caller did not cause it, whatever its message says,
// and does not get the message: it can name the account and the identity of
// the service.
func IsProviderError(err error) bool {
	if errors.IsAny(err, ErrKeyUnavailable, ErrRegistryClosed, ErrOrgKeyProvidersClosed) || cloudCode(err) != noCloudCode {
		return true
	}
	// a request of the AWS SDK that got no answer
	var op interface {
		Service() string
		Operation() string
	}
	return errors.As(err, &op)
}

// issuerRequestError is an error the request of an issuer causes. It
// has the message of its cause and is ErrInvalidIssuerRequest for errors.Is,
// the one of the standard library included, so the service tells it from a
// failure of its own without reading the message.
type issuerRequestError struct {
	cause error
}

// Error returns the message of the cause
func (e *issuerRequestError) Error() string {
	return e.cause.Error()
}

// Unwrap returns the cause
func (e *issuerRequestError) Unwrap() error {
	return e.cause
}

// Is reports whether the target is ErrInvalidIssuerRequest
func (e *issuerRequestError) Is(target error) bool {
	return target == ErrInvalidIssuerRequest
}

// invalidIssuerRequest returns an error of the request of an issuer
func invalidIssuerRequest(format string, args ...any) error {
	return &issuerRequestError{cause: errors.Errorf(format, args...)}
}
