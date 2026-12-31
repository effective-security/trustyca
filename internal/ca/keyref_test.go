package ca_test

import (
	"context"
	"crypto"
	"io"
	"strings"
	"sync"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// namedKeys is a provider that keeps its keys and has names for them. A name
// can come to give another key: the alias of a key of AWS KMS that is moved,
// or the name of a key of Google Cloud KMS that gets a new version.
type namedKeys struct {
	*keepingProvider
	// follows is how AWS KMS has an alias: the signer of a name is identified
	// by the name, and signs with the key that the name gives when it signs.
	// Otherwise a name gives the signer of the key that it names when it is
	// loaded, identified by that key, as Google Cloud KMS gives a version.
	follows bool
	mu      sync.Mutex
	// names has the ID of the key that a name gives now
	names map[string]string
	// foreign has the IDs of the keys of another account, which the provider
	// reaches by their full names only, as AWS KMS reaches one by its ARN
	foreign map[string]bool
	// onDescribe runs before a key is described, when set
	onDescribe func()
}

// fullNamePrefix starts the full name of a key, which gives that key only
const fullNamePrefix = "account/other/key/"

// fullName returns the full name of the key of the ID
func fullName(keyID string) string {
	return fullNamePrefix + keyID
}

func newNamedKeys(follows bool) *namedKeys {
	return &namedKeys{
		keepingProvider: &keepingProvider{Provider: inmemcrypto.NewProvider()},
		follows:         follows,
		names:           map[string]string{},
		foreign:         map[string]bool{},
	}
}

// newKey makes a key with the label and returns it with its ID
func (p *namedKeys) newKey(t *testing.T, label string) (crypto.Signer, string) {
	t.Helper()
	priv, err := p.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{
		Label: label,
		Type:  certutil.KeyTypeECDSA,
		Size:  256,
	})
	require.NoError(t, err)
	keyID, _, err := p.Provider.IdentifyKey(t.Context(), priv)
	require.NoError(t, err)
	return priv.(crypto.Signer), keyID
}

// give makes the name give the key of the ID
func (p *namedKeys) give(name, keyID string) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.names[name] = keyID
}

// keyOf returns the ID of the key that a name or a full name gives now, and
// whether it is one: an ID gives its key, unless the key is of another
// account
func (p *namedKeys) keyOf(keyID string) (string, bool, error) {
	if to, ok := strings.CutPrefix(keyID, fullNamePrefix); ok {
		return to, true, nil
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	if to, named := p.names[keyID]; named {
		return to, true, nil
	}
	if p.foreign[keyID] {
		return "", false, errors.Wrapf(cryptoprov.ErrKeyNotFound, "key %s", keyID)
	}
	return keyID, false, nil
}

func (p *namedKeys) GetKey(ctx context.Context, keyID string) (crypto.PrivateKey, error) {
	to, named, err := p.keyOf(keyID)
	if err != nil {
		return nil, err
	}
	key, err := p.Provider.GetKey(ctx, to)
	// the signer of a full name is identified by it, as the one of an ARN
	if err != nil || !named || !p.follows && !strings.HasPrefix(keyID, fullNamePrefix) {
		return key, err
	}
	_, label, err := p.Provider.IdentifyKey(ctx, key)
	if err != nil {
		return nil, err
	}
	return &namedSigner{
		prov:  p,
		name:  keyID,
		label: label,
	}, nil
}

func (p *namedKeys) IdentifyKey(ctx context.Context, key crypto.PrivateKey) (string, string, error) {
	if s, ok := key.(*namedSigner); ok {
		return s.name, s.label, nil
	}
	return p.Provider.IdentifyKey(ctx, key)
}

// KeyInfo describes the key that a name gives: under its own ID where the
// signer follows the name, as AWS KMS describes the key of an alias, and
// under the name otherwise, as Google Cloud KMS describes a key that was not
// asked by its version
func (p *namedKeys) KeyInfo(ctx context.Context, keyID string, fields cryptoprov.KeyFields) (*cryptoprov.KeyInfo, error) {
	if p.onDescribe != nil {
		p.onDescribe()
	}
	to, named, err := p.keyOf(keyID)
	if err != nil {
		return nil, err
	}
	ki, err := p.Provider.KeyInfo(ctx, to, fields)
	if err != nil {
		return nil, err
	}
	described := *ki
	described.Name = fullName(to)
	if named && !p.follows && !strings.HasPrefix(keyID, fullNamePrefix) {
		described.ID = keyID
	}
	return &described, nil
}

// ExportKey returns the URI of a key that the provider reaches by the ID
func (p *namedKeys) ExportKey(ctx context.Context, keyID string) (string, []byte, error) {
	_, _, err := p.keyOf(keyID)
	if err != nil {
		return "", nil, err
	}
	return p.keepingProvider.ExportKey(ctx, keyID)
}

// namedSigner signs with the key that its name gives when it signs, and has
// the public key of that key
type namedSigner struct {
	prov  *namedKeys
	name  string
	label string
}

func (s *namedSigner) key() crypto.Signer {
	to, _, err := s.prov.keyOf(s.name)
	if err == nil {
		var key crypto.PrivateKey
		key, err = s.prov.Provider.GetKey(context.Background(), to)
		if err == nil {
			return key.(crypto.Signer)
		}
	}
	panic(err)
}

func (s *namedSigner) Public() crypto.PublicKey {
	return s.key().Public()
}

func (s *namedSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	return s.key().Sign(rand, digest, opts)
}

const importedLabel = "BYO"

// importByName imports a root issuer of the org whose key the URI references
func importByName(f *fixture, org xdb.ID, uri, cert string) (*model.Issuer, error) {
	return f.keys.ImportIssuer(f.ctx, &ca.ImportRequest{
		OrgID:       org,
		Label:       importedLabel,
		Type:        pb.AuthorityType_Root,
		Certificate: cert,
		KeyURI:      uri,
	})
}

// registerRoot stores the row of an imported root with its trust anchor
func registerRoot(t *testing.T, f *fixture, m *model.Issuer) *model.Issuer {
	t.Helper()
	crt, err := certutil.ParseFromPEM([]byte(m.Pem))
	require.NoError(t, err)
	row, err := f.db.RegisterIssuer(f.ctx, m, model.NewRootCertificate(crt, m.OrgID, pb.Trust_Private, m.Pem))
	require.NoError(t, err)
	return row
}

// TestKeys_ImportIssuer_KeyReference covers the reference that an import
// stores for a key that the caller names by a reference that can move: the
// one that the provider reports for the key, so that the issuer keeps its key
// when the name comes to give another one
func TestKeys_ImportIssuer_KeyReference(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		follows bool
	}{
		{name: "an alias that its signer follows", follows: true},
		{name: "a name that gives its newest version", follows: false},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			const name = "alias/byo"
			prov := newNamedKeys(tc.follows)
			f := newFixtureOver(t, prov)
			org, none := xdbID(1), xdb.ID(0)
			keyLabel := ca.KeyLabel(org, none, importedLabel)
			key, keyID := prov.newKey(t, keyLabel)
			_, movedTo := prov.newKey(t, keyLabel)
			prov.give(name, keyID)
			cert := newSelfSignedCA(t, key, "Imported Root")

			m, err := importByName(f, org, inmemURI(prov, name), cert)
			require.NoError(t, err)
			assert.Equal(t, inmemURI(prov, keyID), m.KeyID, "the reference of the key, not its name")
			assert.Equal(t, prov.Manufacturer(), m.KeyProvider)
			assert.Empty(t, m.KeyProtected)
			row := registerRoot(t, f, m)
			f.profile(org, none, peerProfileDef(peerProfile, importedLabel, "1h"))
			pub := ca.NewCrlPublisher(f.db, f.registry)
			crt, err := certutil.ParseFromPEM([]byte(cert))
			require.NoError(t, err)

			// the name gives another key: the issuer has the key of its
			// certificate, in a lookup that builds it
			prov.give(name, movedTo)
			res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: peerProfile})
			require.NoError(t, err)
			leaf, _, err := res.Issuer.Sign(t.Context(), csr.SignRequest{
				Request: newCSR(t, "leaf"),
				Profile: res.ProfileName,
			})
			require.NoError(t, err)
			require.NoError(t, leaf.CheckSignatureFrom(crt))
			crl, published, err := pub.PublishCrl(f.ctx, row, true)
			require.NoError(t, err)
			assert.True(t, published)
			parseCRL(t, crl, row)

			// and the name does not import the certificate any more
			_, err = importByName(f, org, inmemURI(prov, name), cert)
			require.ErrorContains(t, err, "key does not match the certificate")
		})
	}
}

// TestKeys_ImportIssuer_KeyReferenceScope covers the scope of a key that the
// caller names by a reference that can move: it is the scope of the key that
// the stored reference gives
func TestKeys_ImportIssuer_KeyReferenceScope(t *testing.T) {
	t.Parallel()
	for _, follows := range []bool{true, false} {
		const name = "alias/byo"
		prov := newNamedKeys(follows)
		f := newFixtureOver(t, prov)
		org, other, none := xdbID(1), xdbID(2), xdb.ID(0)
		key, keyID := prov.newKey(t, ca.KeyLabel(other, none, importedLabel))
		prov.give(name, keyID)
		cert := newSelfSignedCA(t, key, "Imported Root")

		_, err := importByName(f, org, inmemURI(prov, name), cert)
		require.ErrorIs(t, err, ca.ErrKeyNotInScope, "the key of another org by a name")
		_, missing := importByName(f, org, inmemURI(prov, "alias/none"), cert)
		require.ErrorIs(t, missing, ca.ErrKeyNotInScope)
		assert.Equal(t, err.Error(), missing.Error(), "as a name that gives no key")
		m, err := importByName(f, other, inmemURI(prov, name), cert)
		require.NoError(t, err)
		assert.Equal(t, inmemURI(prov, keyID), m.KeyID)
	}
}

// TestKeys_ImportIssuer_KeyFullName covers a key that the caller names by
// its full name, which gives that key only: the row keeps it, since the
// provider reaches a key of another account by nothing else
func TestKeys_ImportIssuer_KeyFullName(t *testing.T) {
	t.Parallel()
	prov := newNamedKeys(true)
	f := newFixtureOver(t, prov)
	org, none := xdbID(1), xdb.ID(0)
	key, keyID := prov.newKey(t, ca.KeyLabel(org, none, importedLabel))
	prov.foreign[keyID] = true
	cert := newSelfSignedCA(t, key, "Imported Root")

	_, err := importByName(f, org, inmemURI(prov, keyID), cert)
	require.ErrorIs(t, err, ca.ErrKeyNotInScope, "the provider does not reach it by its ID")
	m, err := importByName(f, org, inmemURI(prov, fullName(keyID)), cert)
	require.NoError(t, err)
	assert.Equal(t, inmemURI(prov, fullName(keyID)), m.KeyID)
	registerRoot(t, f, m)
	f.profile(org, none, peerProfileDef(peerProfile, importedLabel, "1h"))
	res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: peerProfile})
	require.NoError(t, err)
	_, _, err = res.Issuer.Sign(t.Context(), csr.SignRequest{
		Request: newCSR(t, "leaf"),
		Profile: res.ProfileName,
	})
	require.NoError(t, err)
}

// TestKeys_ImportIssuer_KeyNameOfAnotherAccount covers a name of a key that
// the provider does not reach by its ID, as the ARN of an alias of a key of
// another account of AWS KMS: the row has the full name of the key, and the
// issuer keeps its key when the name comes to give another one
func TestKeys_ImportIssuer_KeyNameOfAnotherAccount(t *testing.T) {
	t.Parallel()
	const name = "alias/byo"
	prov := newNamedKeys(true)
	f := newFixtureOver(t, prov)
	org, none := xdbID(1), xdb.ID(0)
	keyLabel := ca.KeyLabel(org, none, importedLabel)
	key, keyID := prov.newKey(t, keyLabel)
	_, movedTo := prov.newKey(t, keyLabel)
	prov.foreign[keyID] = true
	prov.foreign[movedTo] = true
	prov.give(name, keyID)
	cert := newSelfSignedCA(t, key, "Imported Root")

	m, err := importByName(f, org, inmemURI(prov, name), cert)
	require.NoError(t, err)
	assert.Equal(t, inmemURI(prov, fullName(keyID)), m.KeyID, "the full name of the key, not its name")
	registerRoot(t, f, m)
	f.profile(org, none, peerProfileDef(peerProfile, importedLabel, "1h"))
	crt, err := certutil.ParseFromPEM([]byte(cert))
	require.NoError(t, err)

	prov.give(name, movedTo)
	res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: peerProfile})
	require.NoError(t, err)
	leaf, _, err := res.Issuer.Sign(t.Context(), csr.SignRequest{
		Request: newCSR(t, "leaf"),
		Profile: res.ProfileName,
	})
	require.NoError(t, err)
	require.NoError(t, leaf.CheckSignatureFrom(crt))

	// a name of a key of another org, which the provider does not reach by
	// its ID either, is of no scope of this org
	other := xdbID(2)
	otherKey, otherID := prov.newKey(t, ca.KeyLabel(other, none, importedLabel))
	prov.foreign[otherID] = true
	prov.give(name, otherID)
	_, err = importByName(f, org, inmemURI(prov, name), newSelfSignedCA(t, otherKey, "Other Root"))
	require.ErrorIs(t, err, ca.ErrKeyNotInScope)
}

// TestKeys_ImportIssuer_KeyReferenceMoves covers a name that comes to give
// the key of another org while an import resolves it: the key that is
// checked is the one of the reference that would be stored
func TestKeys_ImportIssuer_KeyReferenceMoves(t *testing.T) {
	t.Parallel()
	const name = "alias/byo"
	prov := newNamedKeys(true)
	f := newFixtureOver(t, prov)
	org, other, none := xdbID(1), xdbID(2), xdb.ID(0)
	_, keyID := prov.newKey(t, ca.KeyLabel(org, none, importedLabel))
	otherKey, otherID := prov.newKey(t, ca.KeyLabel(other, none, importedLabel))
	prov.give(name, keyID)
	prov.onDescribe = func() { prov.give(name, otherID) }

	_, err := importByName(f, org, inmemURI(prov, name), newSelfSignedCA(t, otherKey, "Imported Root"))
	require.ErrorIs(t, err, ca.ErrKeyNotInScope)
}

// TestCrlPublisher_SignerFollowsReference covers an issuer in memory whose
// signer signs by a reference that comes to give another key: the row was
// stored with the name of the key, and the issuer was built when the name
// gave the key of its certificate. No CRL that its certificate does not
// verify is stored, and its CRL is published again when the name gives its
// key.
func TestCrlPublisher_SignerFollowsReference(t *testing.T) {
	t.Parallel()
	const name = "alias/byo"
	prov := newNamedKeys(true)
	f := newFixtureOver(t, prov)
	org, none := xdbID(1), xdb.ID(0)
	keyLabel := ca.KeyLabel(org, none, importedLabel)
	key, keyID := prov.newKey(t, keyLabel)
	_, movedTo := prov.newKey(t, keyLabel)
	prov.give(name, keyID)
	m, err := importByName(f, org, inmemURI(prov, name), newSelfSignedCA(t, key, "Imported Root"))
	require.NoError(t, err)
	// a row that has the name of its key
	m.KeyID = inmemURI(prov, name)
	row := registerRoot(t, f, m)
	pub := ca.NewCrlPublisher(f.db, f.registry)
	current := func() *model.Issuer {
		t.Helper()
		row, err := f.db.GetIssuer(f.ctx, row.ID.UInt64())
		require.NoError(t, err)
		return row
	}

	crl, published, err := pub.PublishCrl(f.ctx, row, true)
	require.NoError(t, err)
	assert.True(t, published)
	assert.EqualValues(t, 1, crl.CrlNumber)
	parseCRL(t, crl, row)

	prov.give(name, movedTo)
	crl, published, err = pub.PublishCrl(f.ctx, current(), true)
	require.ErrorIs(t, err, ca.ErrKeyNotOfCertificate)
	assert.Nil(t, crl)
	assert.False(t, published)
	stored, err := f.db.GetCrl(f.ctx, row.Skid)
	require.NoError(t, err)
	assert.EqualValues(t, 1, stored.CrlNumber, "the CRL that verifies stays")
	parseCRL(t, stored, row)
	assert.EqualValues(t, 1, current().CrlNumber, "the number of the issuer stays")

	prov.give(name, keyID)
	crl, published, err = pub.PublishCrl(f.ctx, current(), true)
	require.NoError(t, err)
	assert.True(t, published)
	assert.EqualValues(t, 2, crl.CrlNumber)
	parseCRL(t, crl, row)
}

// confinedKeys is a provider that is confined to a part of an account, as the
// one of AWS KMS with an AliasPrefix: it refuses a key outside of it
type confinedKeys struct {
	*namedKeys
	outside string
}

func (p *confinedKeys) GetKey(ctx context.Context, keyID string) (crypto.PrivateKey, error) {
	if keyID == p.outside {
		return nil, errors.WithMessage(awskmscrypto.ErrKeyOutOfScope, keyID)
	}
	return p.namedKeys.GetKey(ctx, keyID)
}

// TestKeys_ImportIssuer_KeyOutsideOfProvider covers a key of the account that
// its provider is not confined to: the answer is the one of a key that does not
// exist, so the key does not show
func TestKeys_ImportIssuer_KeyOutsideOfProvider(t *testing.T) {
	t.Parallel()
	prov := &confinedKeys{namedKeys: newNamedKeys(true)}
	f := newFixtureOver(t, prov)
	org := xdbID(1)
	key, keyID := prov.newKey(t, ca.KeyLabel(org, xdb.ID(0), importedLabel))
	prov.outside = keyID
	cert := newSelfSignedCA(t, key, "Imported Root")

	_, err := importByName(f, org, inmemURI(prov, keyID), cert)
	require.ErrorIs(t, err, ca.ErrKeyNotInScope)
	_, missing := importByName(f, org, inmemURI(prov, "none"), cert)
	require.ErrorIs(t, missing, ca.ErrKeyNotInScope)
	assert.Equal(t, missing.Error(), err.Error())
}
