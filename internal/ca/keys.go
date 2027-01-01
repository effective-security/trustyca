package ca

import (
	"context"
	"crypto"
	"crypto/sha1"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/asn1"
	"encoding/base64"
	"encoding/hex"
	"fmt"
	"regexp"
	"slices"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/dataprotection"
)

const (
	// SoftwareKeyProvider names the provider of a key that no crypto
	// provider holds: the key material is kept wrapped by the data
	// protection provider in key_protected. It is the name of the xpki
	// in-memory provider, which generates such keys and is for tests and
	// development only.
	SoftwareKeyProvider = "inmem"

	// DefaultKeyAlgo is the algorithm of a generated key when the request
	// names none
	DefaultKeyAlgo = csr.AlgoECDSA
	// KeyAlgoRSA, KeyAlgoECDSA and KeyAlgoMLDSA are the algorithms a KeySpec
	// accepts, as csr.KeyRequest spells them; "MLDSA" is accepted for
	// KeyAlgoMLDSA (pbconv.NormalKeyAlgo)
	KeyAlgoRSA   = csr.AlgoRSA
	KeyAlgoECDSA = csr.AlgoECDSA
	KeyAlgoMLDSA = csr.AlgoMLDSA
	// DefaultKeySize is the curve of a generated key when the request names
	// none
	DefaultKeySize = 256

	// keyURIPrefix starts a reference to a key in a crypto provider, which
	// cryptoprov resolves to the provider and the key
	keyURIPrefix = "pkcs11:"
	// keyLabelFormat is the label of the key of an issuer in its provider
	keyLabelFormat = "trustyca/%d/%d/%s"

	// discardTimeout bounds the removal of a key whose issuer was not made,
	// and so how much longer a provider that hangs holds the transaction of
	// a registration
	discardTimeout = 10 * time.Second
)

// KeySpec returns the algorithm and size of the key to generate for a
// request; a nil or empty specification takes the defaults, and a size the
// algorithm does not accept is an error, ErrInvalidIssuerRequest for
// errors.Is. The algorithm is returned in the spelling of csr.KeyRequest: RSA,
// ECDSA or ML-DSA. The algorithms and their sizes are those of
// pbconv.KeySizes, which an issuer is reported by too
// (pb.Issuer.KeySpecUnsupported).
func KeySpec(spec *pb.KeySpec) (string, int, error) {
	algo := DefaultKeyAlgo
	size := DefaultKeySize
	if spec != nil {
		if spec.Algo != "" {
			algo = pbconv.NormalKeyAlgo(spec.Algo)
		}
		if spec.Size != 0 {
			size = int(spec.Size)
		}
	}
	sizes, ok := pbconv.KeySizes(algo)
	if !ok {
		return "", 0, invalidIssuerRequest("unsupported key algorithm: %s", algo)
	}
	if !slices.Contains(sizes, size) {
		return "", 0, invalidIssuerRequest("unsupported %s key size: %d", algo, size)
	}
	return algo, size, nil
}

// CheckOCSPSigner refuses the settings of an issuer with an OcspURL and no
// DelegatedOcspProfile: the key of an issuer signs no OCSP response, whatever
// its algorithm, so that a CA certificate needs no digital signature usage
// (RFC 5280 section 4.2.1.3) and the CA key stays off the public OCSP path. It
// is checked when the issuer is registered, imported, activated or its settings
// change, before a key is generated, so that the operator learns of it from the
// request and not from the first OCSP request.
func CheckOCSPSigner(cfg *pb.IssuerConfig) error {
	if cfg != nil && cfg.OcspURL != "" && cfg.DelegatedOcspProfile == "" {
		return errors.WithStack(ErrOCSPSignerRequired)
	}
	return nil
}

// KeyLabel returns the label of the key of an issuer in its crypto provider:
// trustyca/{org}/{project}/{label}, with 0 as the project of an org-wide
// issuer
func KeyLabel(orgID, projectID xdb.ID, label string) string {
	return fmt.Sprintf(keyLabelFormat, orgID.UInt64(), projectID.UInt64(), label)
}

// keyURIPinRE matches a PIN attribute of a key URI, in its path or in its
// query (RFC 7512 section 2.4): pin-value has the PIN itself, pin-source
// says where to read it
var keyURIPinRE = regexp.MustCompile(`(^|[:;?&])pin-(value|source)=`)

// IsKeyURI returns true when the key is a reference to a key in a crypto
// provider rather than key material
func IsKeyURI(key string) bool {
	return strings.HasPrefix(strings.TrimSpace(key), keyURIPrefix)
}

// KeyRef locates the private key of an issuer; it is stored in the key
// columns of the issuer row and never carries plain key material
type KeyRef struct {
	// Provider is the name of the key provider that holds the key
	// (KeyProvider.Name), or SoftwareKeyProvider
	Provider string
	// ProviderID is the row of a key provider of the org
	// (KeyProvider.RowID); zero for a provider of the deployment
	ProviderID uint64
	// KeyID is the URI of the key in its provider, or the key label of a
	// software key
	KeyID string
	// Protected is the wrapped PEM of a software key; empty for a key a
	// provider holds
	Protected string
}

// Apply sets the key columns of the issuer row
func (r *KeyRef) Apply(m *model.Issuer) {
	m.KeyProvider = r.Provider
	m.KeyProviderID = xdb.ID(0)
	if r.ProviderID != 0 {
		m.KeyProviderID = xdb.NewID(r.ProviderID)
	}
	m.KeyID = r.KeyID
	m.KeyProtected = xdb.NULLString(r.Protected)
}

// Keys generates, loads and protects the private keys of the issuers. A key
// generated in a KMS or HSM provider is referenced by its URI and never
// leaves the provider; a software key is wrapped by the data protection
// provider before it is stored.
type Keys struct {
	// providers are the key providers of the authorities, in the order of
	// preference; the list does not change after NewKeys
	providers []*KeyProvider
	// crypto has the crypto providers of providers, to resolve a key URI
	// to its provider; nil when there is no provider
	crypto *cryptoprov.Crypto
	dp     dataprotection.Provider
	// softwareKeys allows keys that no crypto provider holds, which are
	// stored wrapped; off in production
	softwareKeys bool
	// orgs has the key providers the orgs bring; nil when the instance has
	// none. It is set before the first use of Keys.
	orgs *OrgKeyProviders
}

// NewKeys returns the key management over the key providers of the
// authorities, in their order of preference, and the data protection
// provider; either may be empty when the deployment has none, and the
// operations that need it fail. Two providers with one name, or with the
// manufacturer and model of each other, are refused: a key URI names its
// provider by them. Software keys are allowed until DisableSoftwareKeys.
func NewKeys(providers []*KeyProvider, dp dataprotection.Provider) (*Keys, error) {
	k := &Keys{
		dp:           dp,
		softwareKeys: true,
	}
	for _, p := range providers {
		if p == nil || p.Provider == nil {
			return nil, errors.New("key provider is required")
		}
		if strings.HasPrefix(p.Provider.Model(), orgProviderModelPrefix) {
			// a key URI with such a model is of a provider of an org
			return nil, errors.Errorf("key provider %s: a model with the prefix %s is reserved", p.Name, orgProviderModelPrefix)
		}
		for _, other := range k.providers {
			if other.Name == p.Name {
				return nil, errors.Errorf("duplicate key provider name: %s", p.Name)
			}
			if sameCryptoProvider(other.Provider, p.Provider) {
				return nil, errors.Errorf("key providers %s and %s are the same crypto provider: %s/%s",
					other.Name, p.Name, p.Provider.Manufacturer(), p.Provider.Model())
			}
		}
		var err error
		if k.crypto == nil {
			k.crypto, err = cryptoprov.New(p.Provider, nil)
		} else {
			err = k.crypto.Add(p.Provider)
		}
		if err != nil {
			return nil, errors.WithMessagef(err, "unable to add key provider %s", p.Name)
		}
		k.providers = append(k.providers, p)
	}
	return k, nil
}

// DisableSoftwareKeys refuses, with ErrSoftwareKeysDisabled, every key that
// no crypto provider holds: a key the inmem provider generates and the PEM
// key of an import, which would be stored wrapped in key_protected. A production configuration disables
// them (ca.allow_software_keys), so that every issuer key lives in a KMS or
// an HSM; the wrapped keys of existing rows still load.
func (k *Keys) DisableSoftwareKeys() {
	k.softwareKeys = false
}

// SetOrgProviders adds the key providers the orgs bring. It is called once,
// before the first use of Keys.
func (k *Keys) SetOrgProviders(orgs *OrgKeyProviders) {
	k.orgs = orgs
}

// OrgProviders returns the key providers the orgs bring; nil when the
// instance has none, or no key management at all
func (k *Keys) OrgProviders() *OrgKeyProviders {
	if k == nil {
		return nil
	}
	return k.orgs
}

// ReservedName reports whether a key provider of the org cannot have the
// name: it is the name of a provider of the deployment that the org can
// use, or of the software keys
func (k *Keys) ReservedName(name string, orgID xdb.ID) bool {
	return name == SoftwareKeyProvider || slices.ContainsFunc(k.providers, func(p *KeyProvider) bool {
		return p.Name == name && p.AdmitsOrg(orgID)
	})
}

// KeyProviders returns every key provider of the deployment, in the order of
// preference
func (k *Keys) KeyProviders() []*KeyProvider {
	return slices.Clone(k.providers)
}

// AvailableProviders lists usable providers across orgs for operator discovery.
// It does not select a provider for a key operation.
func (k *Keys) AvailableProviders(typ pb.AuthorityType_Enum) []*KeyProvider {
	return k.providersFor(typ, nil)
}

// Providers returns the key providers the org may keep a key of the
// authority type in, in the order of preference: its own ones that are
// Active and that a new issuer may use (CheckNewIssuer), then those of the
// deployment. Unknown asks for every type. A
// software provider is left out when software keys are disabled, and so is a
// provider of the deployment whose name one of the org has (hasName): the
// name of each one listed selects it. The providers of the org are
// descriptions only: Provider loads one.
func (k *Keys) Providers(ctx context.Context, orgID xdb.ID, typ pb.AuthorityType_Enum) ([]*KeyProvider, error) {
	var list []*KeyProvider
	rows, err := k.orgs.rows(ctx, orgID)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if row.Status != pb.KeyProviderStatus_Active || k.orgs.CheckNewIssuer(row) != nil {
			continue
		}
		p := describeOrgProvider(row)
		if p.TakesType(typ) {
			list = append(list, p)
		}
	}
	for _, p := range k.providersFor(typ, &orgID) {
		if !hasName(rows, p.Name) {
			list = append(list, p)
		}
	}
	return list, nil
}

// hasName reports whether the org has a key provider with the name, in any
// status and for any authority type. The name is then the one of the org
// only: a provider of the deployment that got it later (ReservedName refuses
// the other order) is not used in its place, since a caller who names the KMS
// of the org must not get a key in another one.
func hasName(rows model.KeyProviderSlice, name string) bool {
	return slices.ContainsFunc(rows, func(row *model.KeyProvider) bool {
		return row.Name == name
	})
}

func (k *Keys) providersFor(typ pb.AuthorityType_Enum, orgID *xdb.ID) []*KeyProvider {
	var list []*KeyProvider
	for _, p := range k.providers {
		if (orgID == nil || p.AdmitsOrg(*orgID)) && p.TakesType(typ) && k.usable(p) {
			list = append(list, p)
		}
	}
	return list
}

// Provider returns the key provider an issuer of the org and the authority
// type keeps its key in: the one with the name, or the first that admits
// them when the name is empty. The providers of the org come before those of
// the deployment. A provider that does not exist, one that does not admit the
// org or does not take the type, and no provider at all are the same
// ErrKeyProviderNotFound, so that the providers of others do not show; a
// provider of the org that is Pending is ErrKeyProviderNotActive. A name the
// org has is never the one of the deployment (hasName). A provider of the org
// that a new issuer may not use for its role is the error of CheckNewIssuer,
// also when the name is empty; it or one that does not load is an error, and no
// other one is tried. A provider of the org is kept in memory unless the org
// forgot or refreshed one while this lookup read its rows
// (OrgKeyProviders.load): it is then of this lookup only, and retired.
func (k *Keys) Provider(ctx context.Context, name string, orgID xdb.ID, typ pb.AuthorityType_Enum) (*KeyProvider, error) {
	gen := k.orgs.generation(orgID.UInt64())
	rows, err := k.orgs.rows(ctx, orgID)
	if err != nil {
		return nil, err
	}
	for _, row := range rows {
		if name != "" && row.Name != name {
			continue
		}
		if !describeOrgProvider(row).TakesType(typ) {
			continue
		}
		if row.Status != pb.KeyProviderStatus_Active {
			if name != "" {
				return nil, errors.WithMessage(ErrKeyProviderNotActive, name)
			}
			continue
		}
		err = k.orgs.CheckNewIssuer(row)
		if err != nil {
			return nil, err
		}
		return k.orgs.load(ctx, gen, row)
	}
	for _, p := range k.providers {
		if name != "" && p.Name != name {
			continue
		}
		if !p.Admits(orgID, typ) || hasName(rows, p.Name) {
			continue
		}
		if !k.usable(p) {
			if name != "" {
				return nil, errors.WithStack(ErrSoftwareKeysDisabled)
			}
			continue
		}
		return p, nil
	}
	if name == "" {
		return nil, errors.WithMessagef(ErrKeyProviderNotFound, "no key provider for %s", typ.String())
	}
	return nil, errors.WithMessage(ErrKeyProviderNotFound, name)
}

// usable reports whether keys may be generated in the provider: a software
// provider is not when software keys are disabled
func (k *Keys) usable(p *KeyProvider) bool {
	return k.softwareKeys || p.Kind() != pb.KeyProviderKind_Software
}

// providerOfURI returns the key provider that has the key of a URI: kp, the
// provider of the org the caller names, when the URI names it too, or the
// provider of the deployment that the URI names when kp is nil. A URI never
// selects the provider of an org.
func (k *Keys) providerOfURI(kp *KeyProvider, puri cryptoprov.PrivateKeyURI) (*KeyProvider, error) {
	if kp != nil {
		if kp.isNamedBy(puri) {
			return kp, nil
		}
	} else {
		for _, p := range k.providers {
			if p.isNamedBy(puri) {
				return p, nil
			}
		}
	}
	return nil, errors.WithMessagef(ErrKeyProviderNotFound, "%s/%s", puri.Manufacturer(), puri.Model())
}

// orgProviderOf returns the key provider of the org that the issuer row
// names; nil when the key is in a provider of the deployment
func (k *Keys) orgProviderOf(ctx context.Context, m *model.Issuer) (*KeyProvider, error) {
	if m.KeyProviderID.IsZero() {
		return nil, nil
	}
	kp, err := k.orgs.byID(ctx, m.OrgID.UInt64(), m.KeyProviderID.UInt64())
	if err != nil {
		return nil, errors.WithMessagef(err, "key provider of issuer %s", idString(m.ID))
	}
	return kp, nil
}

// Generate generates the key of an issuer in the provider, with the label
// and specification, and signs the certificate request with it. It returns
// the PEM encoded CSR, the signer and the reference to store on the row. A
// failure after the key was made discards it (discardKey).
func (k *Keys) Generate(ctx context.Context, kp *KeyProvider, keyLabel string, spec *pb.KeySpec, req *csr.CertificateRequest) (_ []byte, _ crypto.Signer, _ *KeyRef, err error) {
	algo, size, err := KeySpec(spec)
	if err != nil {
		return nil, nil, nil, err
	}
	prov := &madeKey{Provider: kp.Provider}
	defer func() {
		if err != nil {
			discardKey(ctx, kp, prov.key, keyLabel)
		}
	}()
	c := csr.NewProvider(prov)
	req.KeyRequest = c.NewKeyRequest(keyLabel, algo, size, csr.SigningKey)
	csrPEM, priv, keyID, err := c.GenerateKeyAndRequest(ctx, req)
	if err != nil {
		return nil, nil, nil, errors.WithMessage(err, "unable to generate key")
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, nil, nil, errors.Errorf("generated key of %T type does not sign", priv)
	}
	uri, exported, err := prov.ExportKey(ctx, keyID)
	if err != nil {
		return nil, nil, nil, errors.WithMessage(err, "unable to export key")
	}
	if len(exported) == 0 {
		exported = []byte(uri)
	}
	ref, err := k.KeyRefFromExport(ctx, kp, keyLabel, exported)
	if err != nil {
		return nil, nil, nil, err
	}
	return csrPEM, signer, ref, nil
}

// KeyRefFromExport returns the reference of a key its provider exported
// (cryptoprov.KeyGenerator.ExportKey, or the key authority.NewRoot returns):
// a key URI references the key in the provider, key material is wrapped
// and the reference carries the key label
func (k *Keys) KeyRefFromExport(ctx context.Context, kp *KeyProvider, keyLabel string, exported []byte) (*KeyRef, error) {
	key := strings.TrimSpace(string(exported))
	if key == "" {
		return nil, errors.New("exported key is empty")
	}
	if IsKeyURI(key) {
		return &KeyRef{
			Provider:   kp.Name,
			ProviderID: kp.RowID,
			KeyID:      key,
		}, nil
	}
	if kp.RowID != 0 {
		return nil, errors.Errorf("key provider %s exported the key", kp.Name)
	}
	if !k.softwareKeys {
		return nil, errors.WithStack(ErrSoftwareKeysDisabled)
	}
	protected, err := k.ProtectKey(ctx, []byte(key))
	if err != nil {
		return nil, err
	}
	return &KeyRef{
		Provider:  SoftwareKeyProvider,
		KeyID:     keyLabel,
		Protected: protected,
	}, nil
}

// ProtectKey wraps the PEM of a software key with the data protection
// provider; the result is what key_protected stores
func (k *Keys) ProtectKey(ctx context.Context, keyPEM []byte) (string, error) {
	if k.dp == nil {
		return "", errors.New("data protection provider is not configured")
	}
	protected, err := k.dp.Protect(ctx, keyPEM)
	if err != nil {
		return "", errors.WithMessage(err, "unable to protect key")
	}
	return base64.RawURLEncoding.EncodeToString(protected), nil
}

// Signer returns the signer of an issuer row: the wrapped software key, or
// the key its URI references in the key provider of the org that the row
// names, or in the provider of the deployment that the URI names
func (k *Keys) Signer(ctx context.Context, m *model.Issuer) (crypto.Signer, error) {
	kp, err := k.orgProviderOf(ctx, m)
	if err != nil {
		return nil, err
	}
	return k.signer(ctx, kp, m)
}

// signer is Signer with the key provider of the org the row names, nil for a
// provider of the deployment
func (k *Keys) signer(ctx context.Context, kp *KeyProvider, m *model.Issuer) (crypto.Signer, error) {
	if kp != nil {
		// the provider refuses a URI that names another one before any
		// request
		signer, err := cryptoprov.NewSignerFrom(ctx, kp.Provider, m.KeyID)
		if err != nil {
			return nil, errors.WithMessagef(err, "unable to load key of issuer %s", idString(m.ID))
		}
		return signer, nil
	}
	if protected := m.KeyProtected.String(); protected != "" {
		if k.dp == nil {
			return nil, errors.New("data protection provider is not configured")
		}
		raw, err := base64.RawURLEncoding.DecodeString(protected)
		if err != nil {
			return nil, errors.WithMessagef(err, "invalid protected key of issuer %s", idString(m.ID))
		}
		keyPEM, err := k.dp.Unprotect(ctx, raw)
		if err != nil {
			// the key is bound to the seed of the data protection provider,
			// but the data may also be malformed: the cause is kept, and
			// nothing is advised about the row, since a tenant or imported
			// issuer holds the only copy of its key here
			return nil, errors.WithMessagef(err, "unable to unprotect key of issuer %s: check that the data protection seed (TRUSTYCA_DP_SEED) is the one the key was wrapped under", idString(m.ID))
		}
		return signerFromPEM(keyPEM)
	}
	if IsKeyURI(m.KeyID) {
		if k.crypto == nil {
			return nil, errors.New("crypto providers are not configured")
		}
		signer, err := k.crypto.NewSignerFromPEM(ctx, []byte(m.KeyID))
		if err != nil {
			return nil, errors.WithMessagef(err, "unable to load key of issuer %s", idString(m.ID))
		}
		return signer, nil
	}
	return nil, errors.Errorf("issuer %s has no key", idString(m.ID))
}

// ImportKey returns the signer and the reference of an existing key: by its
// URI in a crypto provider, or as PEM, which is wrapped. kp is the key
// provider of the org that has the key of the URI; nil is a provider of the
// deployment, which the URI names. The key must be the private key of the
// public key. Whose key it is is not checked here: ImportIssuer does it for
// an org. A provider that does not give the key is ErrKeyUnavailable.
//
// The reference of a key of a URI is the one that its provider reports for
// the key (reportedKey), not the URI: the URI can name the key by a reference
// that comes to give another key, and the reference of an issuer must not.
func (k *Keys) ImportKey(ctx context.Context, kp *KeyProvider, keyURI string, keyPEM []byte, keyLabel string, pub crypto.PublicKey) (crypto.Signer, *KeyRef, error) {
	return k.importKey(ctx, kp, keyURI, keyPEM, keyLabel, pub, nil)
}

// keyScope is whose key an import takes by its URI: a key of the org and the
// project, in a provider that takes the authority type
type keyScope struct {
	orgID     xdb.ID
	projectID xdb.ID
	typ       pb.AuthorityType_Enum
}

// importKey is ImportKey for a key of the scope, when one is given: the key
// of a URI is checked to be of it before it is compared with the public key
// (scopedKey), so that the key of another scope is not told from a key that
// does not exist.
func (k *Keys) importKey(ctx context.Context, kp *KeyProvider, keyURI string, keyPEM []byte, keyLabel string, pub crypto.PublicKey, scope *keyScope) (crypto.Signer, *KeyRef, error) {
	var signer crypto.Signer
	var ref *KeyRef
	switch {
	case keyURI != "":
		var key *providerKey
		var err error
		kp, key, err = k.keyOfURI(ctx, kp, keyURI, scope)
		if err != nil {
			return nil, nil, err
		}
		signer = key.signer
		ref = &KeyRef{
			Provider:   kp.Name,
			ProviderID: kp.RowID,
			KeyID:      key.uri,
		}
	case len(keyPEM) > 0:
		if kp != nil {
			return nil, nil, errors.New("a key provider takes the URI of a key it has, not a PEM key")
		}
		if !k.softwareKeys {
			return nil, nil, errors.WithStack(ErrSoftwareKeysDisabled)
		}
		var err error
		signer, err = signerFromPEM(keyPEM)
		if err != nil {
			return nil, nil, err
		}
		protected, err := k.ProtectKey(ctx, keyPEM)
		if err != nil {
			return nil, nil, &keyError{cause: err}
		}
		ref = &KeyRef{
			Provider:  SoftwareKeyProvider,
			KeyID:     keyLabel,
			Protected: protected,
		}
	default:
		return nil, nil, errors.New("key is required")
	}
	if !PublicKeysEqual(signer.Public(), pub) {
		return nil, nil, errors.New("key does not match the certificate")
	}
	return signer, ref, nil
}

// keyOfURI returns the key that a URI references, as its provider reports it
// (reportedKey), with the key provider that has it: kp, or the provider of
// the deployment that the URI names when kp is nil (providerOfURI). With a
// scope, the key must be of it (scopedKey). A provider that does not give the
// key is ErrKeyUnavailable.
func (k *Keys) keyOfURI(ctx context.Context, kp *KeyProvider, keyURI string, scope *keyScope) (*KeyProvider, *providerKey, error) {
	keyURI = strings.TrimSpace(keyURI)
	if !IsKeyURI(keyURI) {
		return nil, nil, errors.New("invalid key URI")
	}
	if keyURIPinRE.MatchString(keyURI) {
		return nil, nil, errors.WithStack(ErrKeyURIWithPIN)
	}
	puri, err := cryptoprov.ParsePrivateKeyURI(keyURI)
	if err != nil {
		return nil, nil, errors.WithMessage(err, "invalid key URI")
	}
	if scope != nil {
		return k.scopedKey(ctx, kp, puri, keyURI, scope)
	}
	kp, err = k.providerOfURI(kp, puri)
	if err != nil {
		return nil, nil, err
	}
	key, err := reportedKey(ctx, kp.Provider, puri, keyURI)
	if err != nil {
		return nil, nil, &keyError{cause: err}
	}
	return kp, key, nil
}

// scopedKey returns the key that a URI references when it is of the org and
// the project of the scope, in a provider the org may keep a key of the
// authority type in: its label, as the provider has it and not as the URI
// says, is one of KeyLabel in that scope. The label is the one of the key
// that the stored reference gives (reportedKey), not of a key that the URI
// named when it was read. The providers are shared by the orgs, and a match
// with the certificate says nothing of the owner. A key of another scope, a
// key the provider does not have or is not confined to, and a provider that does not admit the org
// or the type are the same ErrKeyNotInScope, so that the keys and the
// providers of others do not show. A provider that fails is
// ErrKeyUnavailable. The same holds for the provider kp of the org, when the
// caller names one: its account can have the keys of other systems, and of
// other projects.
func (k *Keys) scopedKey(ctx context.Context, kp *KeyProvider, puri cryptoprov.PrivateKeyURI, keyURI string, scope *keyScope) (*KeyProvider, *providerKey, error) {
	prefix := KeyLabel(scope.orgID, scope.projectID, "")
	notInScope := func() error {
		return errors.WithMessagef(ErrKeyNotInScope, "the label of the key in its provider must start with %s", prefix)
	}
	kp, err := k.providerOfURI(kp, puri)
	if err != nil || !kp.Admits(scope.orgID, scope.typ) {
		logger.ContextKV(ctx, xlog.WARNING,
			"reason", "key_provider_not_admitted",
			"org_id", idString(scope.orgID),
			"project_id", idString(scope.projectID),
			"type", scope.typ.String())
		return nil, nil, notInScope()
	}
	key, err := reportedKey(ctx, kp.Provider, puri, keyURI)
	if err != nil {
		if errors.IsAny(err, cryptoprov.ErrKeyNotFound, awskmscrypto.ErrKeyOutOfScope) {
			return nil, nil, notInScope()
		}
		return nil, nil, &keyError{cause: err}
	}
	stored := prefix
	if kp.Provider.Type() == cryptoprov.ProviderTypeGCP {
		stored = gcpLabel(prefix)
	}
	if !strings.HasPrefix(key.label, stored) {
		logger.ContextKV(ctx, xlog.WARNING,
			"reason", "key_not_in_scope",
			"org_id", idString(scope.orgID),
			"project_id", idString(scope.projectID),
			"key_provider", kp.Name,
			"key_label", key.label)
		return nil, nil, notInScope()
	}
	return kp, key, nil
}

// providerKey is a key that a crypto provider keeps, as an import takes it
type providerKey struct {
	// uri is the reference of the key that the provider reports
	uri string
	// label is the label of the key in the provider
	label string
	// signer signs with the key of uri
	signer crypto.Signer
}

// reportedKey loads the key that a URI references in the provider and returns
// it by the reference that the provider reports for it. The URI of a caller
// can name a key by a reference that comes to give another key: an alias of
// AWS KMS, which can be moved, or the name of a key of Google Cloud KMS, which
// gives its newest version. The reference that is returned does not: it has
// the ID of the key of AWS KMS, or its ARN when the key is of another
// account, the version of Google Cloud KMS and the ID of the object of a
// PKCS#11 token, in the URI that the provider exports for a key it makes,
// with nothing else the caller wrote. The label and the signer
// are those of the key that this reference gives, loaded by it: a name that
// moved while it was resolved gives its new key here, and that key is the one
// that is checked.
//
// The ID is the one of the description of the key where the provider
// describes its keys (cryptoprov.KeyManager): AWS KMS identifies the signer
// of an alias by the alias. A key that was loaded by its full name, the ARN
// of a key of AWS KMS, keeps it: it gives that key only, and a key of another
// account is reached by nothing else. So a name of a key that the provider
// does not have under its ID, the ARN of an alias of a key of another
// account, gives the full name of the description. A provider that exports
// no URI for the key keeps no key outside this process (the in-memory
// provider of tests): the URI of the caller stays, and must name the key by
// its ID.
func reportedKey(ctx context.Context, prov cryptoprov.Provider, puri cryptoprov.PrivateKeyURI, keyURI string) (*providerKey, error) {
	priv, err := cryptoprov.LoadPrivateKeyFrom(ctx, prov, keyURI)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to load key")
	}
	keyID, _, err := prov.IdentifyKey(ctx, priv)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to identify key")
	}
	// fullName is the full name of a key that was loaded by another reference
	var fullName string
	if km, ok := prov.(cryptoprov.KeyManager); ok {
		// no group of fields: the ID and the name are all that is asked
		ki, err := km.KeyInfo(ctx, keyID, 0)
		if err != nil {
			return nil, errors.WithMessage(err, "unable to describe key")
		}
		if ki.Name != keyID {
			keyID = ki.ID
			fullName = ki.Name
		}
	}
	uri, _, err := prov.ExportKey(ctx, keyID)
	if fullName != "" && errors.Is(err, cryptoprov.ErrKeyNotFound) {
		// the provider does not have the key under its ID
		uri, _, err = prov.ExportKey(ctx, fullName)
	}
	if err != nil {
		return nil, errors.WithMessage(err, "unable to export the reference of the key")
	}
	if uri == "" {
		if keyID != puri.ID() {
			return nil, errors.Errorf("key provider %s reports no reference of the key", prov.Manufacturer())
		}
		uri = keyURI
	}
	priv, err = cryptoprov.LoadPrivateKeyFrom(ctx, prov, uri)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to load key")
	}
	_, label, err := prov.IdentifyKey(ctx, priv)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to identify key")
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, errors.Errorf("loaded key of %T type does not sign", priv)
	}
	return &providerKey{
		uri:    uri,
		label:  label,
		signer: signer,
	}, nil
}

// gcpLabel returns the start of a key label as Google Cloud KMS stores it
// (gcpkmscrypto.KeyLabelAndID): in lower case, with a hyphen in the place of
// every character a label cannot have
func gcpLabel(prefix string) string {
	return strings.Map(func(r rune) rune {
		if r >= 'a' && r <= 'z' || r >= '0' && r <= '9' || r == '-' || r == '_' {
			return r
		}
		return '-'
	}, strings.ToLower(prefix))
}

// Destroy removes the key of an issuer from its crypto provider. A software
// key has no provider copy: it is destroyed when the row clears
// key_protected.
//
// No error says that the provider has the key no more: this call removed it
// or scheduled its removal, as a cloud KMS does, or the key was not there,
// so a caller that tries again after a failure completes (keyGone). An error
// says that the key is still in the provider: ErrKeysNotManaged for a
// provider that removes no keys, else the failure of the provider.
func (k *Keys) Destroy(ctx context.Context, m *model.Issuer) error {
	remove, err := k.Removal(ctx, m)
	if err != nil || remove == nil {
		return err
	}
	return remove(ctx)
}

// KeyRemoval removes the key of an issuer from the crypto provider that
// Keys.Removal found for it, with the errors of Keys.Destroy. It asks the
// provider only: it reads no row.
type KeyRemoval func(ctx context.Context) error

// Removal finds the crypto provider that has the key of an issuer and returns
// the removal of the key from it, which is what Destroy runs; nil for a
// software key. A key provider of an org that is not in memory is read from
// its row here, so a caller that removes the key inside a transaction asks
// for the removal before it opens one: the read would take another
// connection while the transaction holds its own. The errors are those of
// Destroy for a provider that is not found or removes no keys
// (ErrKeysNotManaged).
func (k *Keys) Removal(ctx context.Context, m *model.Issuer) (KeyRemoval, error) {
	if !IsKeyURI(m.KeyID) {
		return nil, nil
	}
	puri, err := cryptoprov.ParsePrivateKeyURI(m.KeyID)
	if err != nil {
		return nil, errors.WithMessagef(err, "invalid key URI of issuer %s", idString(m.ID))
	}
	prov, err := k.cryptoProviderOf(ctx, m, puri)
	if err != nil {
		return nil, err
	}
	km, err := keyManager(prov)
	if err != nil {
		return nil, err
	}
	keyID, issuerID := puri.ID(), idString(m.ID)
	return func(ctx context.Context) error {
		err := km.DestroyKey(ctx, keyID)
		if err == nil {
			return nil
		}
		gone, stateErr := keyGone(ctx, km, keyID, err)
		switch {
		case gone:
			return nil
		case stateErr != nil:
			return errors.WithMessagef(stateErr, "unable to destroy key of issuer %s: %s: unable to read its state", issuerID, err.Error())
		}
		return errors.WithMessagef(err, "unable to destroy key of issuer %s", issuerID)
	}, nil
}

// keyGone reports whether a key that the provider did not destroy, for the
// reason of err, is one it has no more: it does not know the key, or it says
// that the key is destroyed or scheduled to be, which a cloud KMS refuses to
// schedule again. A provider that refuses to say is one that still has the
// key. The error is a state that could not be read for a reason that may pass
// (ProviderRefusal): err may then be the refusal of a key that is gone.
func keyGone(ctx context.Context, km cryptoprov.KeyManager, keyID string, err error) (bool, error) {
	if errors.Is(err, cryptoprov.ErrKeyNotFound) {
		return true, nil
	}
	ki, err := km.KeyInfo(ctx, keyID, cryptoprov.KeyFieldState)
	if err != nil {
		if errors.Is(err, cryptoprov.ErrKeyNotFound) {
			return true, nil
		}
		if _, refused := ProviderRefusal(err); refused {
			return false, nil
		}
		return false, err
	}
	return ki.State == cryptoprov.KeyStatePendingDeletion || ki.State == cryptoprov.KeyStateDestroyed, nil
}

// ErrKeysNotManaged is, for errors.Is, the error of Destroy for a key
// provider that removes no keys (no cryptoprov.KeyManager): the key is left
// with the provider, for its operator to remove
var ErrKeysNotManaged = errors.New("the key provider does not manage keys")

// keysNotManagedError is ErrKeysNotManaged with the name of the provider
type keysNotManagedError struct {
	provider string
}

// Error names the provider
func (e *keysNotManagedError) Error() string {
	return "key provider " + e.provider + " does not manage keys"
}

// Unwrap returns ErrKeysNotManaged
func (e *keysNotManagedError) Unwrap() error {
	return ErrKeysNotManaged
}

// keyManager returns the crypto provider as what destroys its keys; not every
// provider does
func keyManager(prov cryptoprov.Provider) (cryptoprov.KeyManager, error) {
	km, ok := prov.(cryptoprov.KeyManager)
	if !ok {
		return nil, errors.WithStack(&keysNotManagedError{provider: prov.Manufacturer()})
	}
	return km, nil
}

// madeKey is the crypto provider that makes the key of one issuer. It records
// the key as the provider returns it, so that the key can be discarded whatever
// xpki does next and returns with an error. It has the methods of
// cryptoprov.Provider only: the optional ones, such as cryptoprov.KeyManager,
// are those of the provider it wraps.
type madeKey struct {
	cryptoprov.Provider
	key crypto.PrivateKey
}

// GenerateKey implements cryptoprov.KeyGenerator
func (p *madeKey) GenerateKey(ctx context.Context, req *cryptoprov.GenerateKeyRequest) (crypto.PrivateKey, error) {
	key, err := p.Provider.GenerateKey(ctx, req)
	if err != nil {
		return nil, err
	}
	p.key = key
	return key, nil
}

// discardKey removes a key that was just made in the provider for an issuer
// that then failed, so that no row references it; a nil key is one that was
// not made. The failure of the issuer is what the caller reports: a key that
// is not removed is logged, for the operator to remove. It does not end with
// ctx, whose end may be what failed the issuer.
func discardKey(ctx context.Context, kp *KeyProvider, key crypto.PrivateKey, keyLabel string) {
	if key == nil {
		return
	}
	ctx, cancel := context.WithTimeout(context.WithoutCancel(ctx), discardTimeout)
	defer cancel()
	keyID, _, err := kp.Provider.IdentifyKey(ctx, key)
	if err == nil {
		var km cryptoprov.KeyManager
		km, err = keyManager(kp.Provider)
		if err == nil {
			err = km.DestroyKey(ctx, keyID)
		}
	}
	if err != nil {
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "destroy_key",
			"key_provider", kp.Name,
			"key_id", keyID,
			"key_label", keyLabel,
			"err", err.Error())
	}
}

// cryptoProviderOf returns the crypto provider that has the key of an issuer
// row, whose URI is puri. A provider that this deployment does not have is
// ErrKeyProviderNotFound for errors.Is.
func (k *Keys) cryptoProviderOf(ctx context.Context, m *model.Issuer, puri cryptoprov.PrivateKeyURI) (cryptoprov.Provider, error) {
	kp, err := k.orgProviderOf(ctx, m)
	if err != nil {
		return nil, err
	}
	if kp != nil {
		_, err = k.providerOfURI(kp, puri)
		if err != nil {
			return nil, errors.WithMessagef(err, "key provider of issuer %s", idString(m.ID))
		}
		return kp.Provider, nil
	}
	if k.crypto == nil {
		return nil, &noProviderError{cause: errors.New("crypto providers are not configured")}
	}
	prov, err := k.crypto.ByManufacturer(puri.Manufacturer(), puri.Model())
	if err != nil {
		// its only failure: the provider is not registered
		return nil, &noProviderError{cause: errors.WithMessagef(err, "key provider of issuer %s", idString(m.ID))}
	}
	return prov, nil
}

// PublicKeysEqual reports whether the two public keys are the same key
func PublicKeysEqual(a, b crypto.PublicKey) bool {
	e, ok := a.(interface {
		Equal(crypto.PublicKey) bool
	})
	return ok && b != nil && e.Equal(b)
}

// signerFromPEM parses the PEM of a software key
func signerFromPEM(keyPEM []byte) (crypto.Signer, error) {
	priv, err := cryptoprov.ParsePrivateKeyPEM(keyPEM)
	if err != nil {
		return nil, errors.WithMessage(err, "invalid key")
	}
	signer, ok := priv.(crypto.Signer)
	if !ok {
		return nil, errors.Errorf("key of %T type does not sign", priv)
	}
	return signer, nil
}

// SubjectKeyID returns the key identifier of a public key: the SHA-1 of its
// subjectPublicKey bits (RFC 5280 section 4.2.1.2 method 1). It is the
// identifier the CA puts in the certificates it issues, the IKID of the
// certificates the key signs and the issuer key hash of their OCSP
// requests, so a Pending issuer is identified by it before it has a
// certificate.
func SubjectKeyID(pub crypto.PublicKey) (string, error) {
	der, err := x509.MarshalPKIXPublicKey(pub)
	if err != nil {
		return "", errors.WithMessage(err, "unable to encode public key")
	}
	var spki struct {
		Algorithm        pkix.AlgorithmIdentifier
		SubjectPublicKey asn1.BitString
	}
	_, err = asn1.Unmarshal(der, &spki)
	if err != nil {
		return "", errors.WithMessage(err, "unable to decode public key")
	}
	sum := sha1.Sum(spki.SubjectPublicKey.Bytes)
	return hex.EncodeToString(sum[:]), nil
}
