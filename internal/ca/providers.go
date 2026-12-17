package ca

import (
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/cryptoprov"
)

// KeyProvider is a key provider of the authorities: a crypto provider under
// the name the API, the issuer rows and the console use, with the authority
// types whose keys it takes and the orgs that may use it. The providers of a
// deployment are a list in the order of preference (Keys), apart from the
// crypto providers of the service itself.
type KeyProvider struct {
	// Name of the provider: the KeyProvider of a request and of an issuer row
	Name string
	// Description of the provider, as the operator wrote it
	Description string
	// Types lists the authority types whose keys the provider takes; empty
	// takes every type
	Types []pb.AuthorityType_Enum
	// Orgs lists the IDs of the orgs that may use the provider; empty admits
	// every org
	Orgs []uint64
	// Provider generates and holds the keys
	Provider cryptoprov.Provider
}

// NewKeyProvider returns the key provider of the crypto provider under the
// name, with the limits a configuration spells: the names of the authority
// types and the IDs of the orgs. An empty list does not limit.
func NewKeyProvider(name, description string, prov cryptoprov.Provider, types, orgs []string) (*KeyProvider, error) {
	name = strings.TrimSpace(name)
	if name == "" {
		return nil, errors.New("key provider name is required")
	}
	if len(name) > model.MaxLenForLabel {
		return nil, errors.Errorf("key provider name is longer than %d: %s", model.MaxLenForLabel, name)
	}
	if prov == nil {
		return nil, errors.Errorf("key provider %s has no crypto provider", name)
	}
	p := &KeyProvider{
		Name:        name,
		Description: description,
		Provider:    prov,
	}
	for _, val := range types {
		typ := pb.AuthorityType_Unknown.Parse(val)
		if typ == pb.AuthorityType_Unknown {
			return nil, errors.Errorf("key provider %s: invalid authority type: %s", name, val)
		}
		if !slices.Contains(p.Types, typ) {
			p.Types = append(p.Types, typ)
		}
	}
	for _, val := range orgs {
		id, err := xdb.ParseID(strings.TrimSpace(val))
		if err != nil || id.IsZero() {
			return nil, errors.Errorf("key provider %s: invalid org ID: %s", name, val)
		}
		if orgID := id.UInt64(); !slices.Contains(p.Orgs, orgID) {
			p.Orgs = append(p.Orgs, orgID)
		}
	}
	return p, nil
}

// AdmitsOrg reports whether the org may use the provider
func (p *KeyProvider) AdmitsOrg(orgID xdb.ID) bool {
	return len(p.Orgs) == 0 || slices.Contains(p.Orgs, orgID.UInt64())
}

// TakesType reports whether the provider takes the keys of the authority
// type; Unknown asks for no type
func (p *KeyProvider) TakesType(typ pb.AuthorityType_Enum) bool {
	return typ == pb.AuthorityType_Unknown || len(p.Types) == 0 || slices.Contains(p.Types, typ)
}

// Admits reports whether the org may keep a key of the authority type in the
// provider
func (p *KeyProvider) Admits(orgID xdb.ID, typ pb.AuthorityType_Enum) bool {
	return p.AdmitsOrg(orgID) && p.TakesType(typ)
}

// Kind returns the kind of the provider, as the API reports it
func (p *KeyProvider) Kind() pb.KeyProviderKind_Enum {
	switch p.Provider.Type() {
	case cryptoprov.ProviderTypeAWS, cryptoprov.ProviderTypeGCP:
		return pb.KeyProviderKind_KMS
	case cryptoprov.ProviderTypePKCS11:
		return pb.KeyProviderKind_PKCS11
	case cryptoprov.ProviderTypeInMemory:
		return pb.KeyProviderKind_Software
	}
	return pb.KeyProviderKind_Unknown
}

// Pb returns the API message of the provider: its name, description, kind
// and types, and nothing of its configuration
func (p *KeyProvider) Pb() *pb.KeyProvider {
	return &pb.KeyProvider{
		Name:        p.Name,
		Description: p.Description,
		Kind:        p.Kind(),
		Types:       slices.Clone(p.Types),
	}
}

// sameCryptoProvider reports whether the two crypto providers are the same
// one of a deployment: a provider is identified by its manufacturer and
// model, as in a key URI
func sameCryptoProvider(a, b cryptoprov.Provider) bool {
	return a.Manufacturer() == b.Manufacturer() && a.Model() == b.Model()
}
