package ca_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"strings"
	"sync"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestKeySpec(t *testing.T) {
	t.Parallel()
	tcases := []struct {
		name string
		spec *pb.KeySpec
		algo string
		size int
		err  string
	}{
		{name: "defaults", algo: "ECDSA", size: 256},
		{name: "empty", spec: &pb.KeySpec{}, algo: "ECDSA", size: 256},
		{name: "size only", spec: &pb.KeySpec{Size: 384}, algo: "ECDSA", size: 384},
		{name: "rsa", spec: &pb.KeySpec{Algo: "rsa", Size: 2048}, algo: "RSA", size: 2048},
		{name: "rsa 4096", spec: &pb.KeySpec{Algo: "RSA", Size: 4096}, algo: "RSA", size: 4096},
		{name: "rsa default size", spec: &pb.KeySpec{Algo: "RSA"}, err: "unsupported RSA key size: 256"},
		{name: "rsa small", spec: &pb.KeySpec{Algo: "RSA", Size: 1024}, err: "unsupported RSA key size: 1024"},
		{name: "p521", spec: &pb.KeySpec{Algo: "ECDSA", Size: 521}, err: "unsupported ECDSA key size: 521"},
		{name: "ml-dsa", spec: &pb.KeySpec{Algo: "ML-DSA", Size: 65}, algo: "ML-DSA", size: 65},
		{name: "ml-dsa lower", spec: &pb.KeySpec{Algo: "ml-dsa", Size: 87}, algo: "ML-DSA", size: 87},
		{name: "mldsa alias", spec: &pb.KeySpec{Algo: " mldsa ", Size: 44}, algo: "ML-DSA", size: 44},
		{name: "ml-dsa default size", spec: &pb.KeySpec{Algo: "ML-DSA"}, err: "unsupported ML-DSA key size: 256"},
		{name: "ml-dsa unknown set", spec: &pb.KeySpec{Algo: "ML-DSA", Size: 128}, err: "unsupported ML-DSA key size: 128"},
		{name: "dsa", spec: &pb.KeySpec{Algo: "DSA", Size: 2048}, err: "unsupported key algorithm: DSA"},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			algo, size, err := ca.KeySpec(tc.spec)
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.algo, algo)
			assert.Equal(t, tc.size, size)
		})
	}
}

func TestKeyLabel(t *testing.T) {
	t.Parallel()
	assert.Equal(t, "trustyca/1/201/L2", ca.KeyLabel(xdb.NewID(1), xdb.NewID(201), "L2"))
	assert.Equal(t, "trustyca/0/0/ROOT", ca.KeyLabel(xdb.ID(0), xdb.ID(0), "ROOT"))
	assert.True(t, ca.IsKeyURI("pkcs11:manufacturer=AWSKMS;id=1"))
	assert.True(t, ca.IsKeyURI("  pkcs11:manufacturer=AWSKMS;id=1\n"))
	assert.False(t, ca.IsKeyURI("-----BEGIN EC PRIVATE KEY-----"))
	assert.False(t, ca.IsKeyURI(""))
}

func TestSubjectKeyID(t *testing.T) {
	t.Parallel()
	// the identifier the authority puts in the certificates it issues
	f := newFixture(t)
	root := f.root(xdb.NewID(1), xdb.ID(0), "R", nil)
	signer, err := f.keys.Signer(f.ctx, root)
	require.NoError(t, err)
	skid, err := ca.SubjectKeyID(signer.Public())
	require.NoError(t, err)
	assert.Equal(t, root.Skid, skid)
	_, err = ca.SubjectKeyID("not a key")
	assert.ErrorContains(t, err, "unable to encode public key")
}

// inmemURI returns the key URI of a key the inmem provider holds
func inmemURI(prov cryptoprov.Provider, keyID string) string {
	return fmt.Sprintf("pkcs11:manufacturer=%s;model=%s;serial=1;type=private;id=%s", prov.Manufacturer(), prov.Model(), keyID)
}

func TestKeys_Generate(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	keyLabel := ca.KeyLabel(xdb.NewID(1), xdb.ID(0), "L2")

	csrPEM, signer, ref, err := f.keys.Generate(f.ctx, f.kp, keyLabel, nil, &csr.CertificateRequest{CommonName: "Generated"})
	require.NoError(t, err)
	assert.Equal(t, ca.SoftwareKeyProvider, ref.Provider)
	assert.Equal(t, keyLabel, ref.KeyID)
	require.NotEmpty(t, ref.Protected)
	assert.NotContains(t, ref.Protected, "PRIVATE KEY", "the key material is wrapped")
	req, err := csr.ParsePEM(csrPEM)
	require.NoError(t, err)
	assert.Equal(t, "Generated", req.Subject.CommonName)
	assert.True(t, ca.PublicKeysEqual(signer.Public(), req.PublicKey))
	assert.IsType(t, &ecdsa.PublicKey{}, signer.Public())

	// the row loads the same key back
	row := &model.Issuer{ID: xdb.NewID(7)}
	ref.Apply(row)
	assert.Equal(t, ca.SoftwareKeyProvider, row.KeyProvider)
	assert.Equal(t, keyLabel, row.KeyID)
	loaded, err := f.keys.Signer(f.ctx, row)
	require.NoError(t, err)
	assert.True(t, ca.PublicKeysEqual(signer.Public(), loaded.Public()))

	// RSA
	_, signer, _, err = f.keys.Generate(f.ctx, f.kp, keyLabel, &pb.KeySpec{Algo: "RSA", Size: 2048}, &csr.CertificateRequest{CommonName: "RSA"})
	require.NoError(t, err)
	assert.Equal(t, "*rsa.PublicKey", fmt.Sprintf("%T", signer.Public()))

	// invalid spec
	_, _, _, err = f.keys.Generate(f.ctx, f.kp, keyLabel, &pb.KeySpec{Algo: "DSA"}, &csr.CertificateRequest{CommonName: "x"})
	assert.EqualError(t, err, "unsupported key algorithm: DSA")

	// a key can only be wrapped with a data protection provider
	keys := newKeys(t, nil, f.prov)
	_, _, _, err = keys.Generate(f.ctx, f.kp, keyLabel, nil, &csr.CertificateRequest{CommonName: "x"})
	assert.EqualError(t, err, "data protection provider is not configured")
}

func TestKeys_Signer(t *testing.T) {
	t.Parallel()
	f := newFixture(t)

	// a key a provider holds is loaded from its URI
	priv, err := f.prov.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{Label: "uri-key", Type: certutil.KeyTypeECDSA, Size: 256})
	require.NoError(t, err)
	keyID, _, err := f.prov.IdentifyKey(t.Context(), priv)
	require.NoError(t, err)
	uri := inmemURI(f.prov, keyID)
	ref, err := f.keys.KeyRefFromExport(f.ctx, f.kp, "label", []byte(uri+"\n"))
	require.NoError(t, err)
	assert.Equal(t, &ca.KeyRef{Provider: inmemcrypto.ProviderName, KeyID: uri}, ref)
	row := &model.Issuer{ID: xdb.NewID(1)}
	ref.Apply(row)
	assert.Empty(t, row.KeyProtected)
	signer, err := f.keys.Signer(f.ctx, row)
	require.NoError(t, err)
	assert.True(t, ca.PublicKeysEqual(priv.(crypto.Signer).Public(), signer.Public()))

	// a provider key that does not exist
	_, err = f.keys.Signer(f.ctx, &model.Issuer{ID: xdb.NewID(2), KeyID: inmemURI(f.prov, "nope")})
	assert.ErrorContains(t, err, "unable to load key of issuer 2")

	// no key reference
	_, err = f.keys.Signer(f.ctx, &model.Issuer{ID: xdb.NewID(3), KeyID: "trustyca/0/0/x"})
	assert.EqualError(t, err, "issuer 3 has no key")

	// a protected key that is not ours
	_, err = f.keys.Signer(f.ctx, &model.Issuer{ID: xdb.NewID(4), KeyProtected: "!!!"})
	assert.ErrorContains(t, err, "invalid protected key of issuer 4")
	_, err = f.keys.Signer(f.ctx, &model.Issuer{ID: xdb.NewID(5), KeyProtected: "AAAA"})
	assert.ErrorContains(t, err, "unable to unprotect key of issuer 5")

	// a key wrapped with another secret
	_, _, ref, err = f.keys.Generate(f.ctx, f.kp, "label", nil, &csr.CertificateRequest{CommonName: "x"})
	require.NoError(t, err)
	ref.Apply(row)
	otherDp, err := dataprotection.NewSymmetric([]byte("other-seed"))
	require.NoError(t, err)
	_, err = newKeys(t, otherDp, f.prov).Signer(f.ctx, row)
	assert.ErrorContains(t, err, "unable to unprotect key of issuer 1")

	// without providers
	none := newKeys(t, nil)
	assert.Empty(t, none.KeyProviders())
	_, err = none.Signer(f.ctx, row)
	assert.EqualError(t, err, "data protection provider is not configured")
	_, err = none.Signer(f.ctx, &model.Issuer{ID: xdb.NewID(6), KeyID: uri})
	assert.EqualError(t, err, "crypto providers are not configured")
	_, err = none.Provider(t.Context(), "", xdbID(1), pb.AuthorityType_Issuing)
	assert.ErrorIs(t, err, ca.ErrKeyProviderNotFound)
	_, _, err = none.ImportKey(f.ctx, nil, uri, nil, "label", signer.Public())
	assert.ErrorIs(t, err, ca.ErrKeyProviderNotFound)
	assert.NoError(t, none.Destroy(f.ctx, row), "a software key needs no provider")
	err = none.Destroy(f.ctx, &model.Issuer{ID: xdb.NewID(7), KeyID: uri})
	assert.EqualError(t, err, "crypto providers are not configured")
	assert.ErrorIs(t, err, ca.ErrKeyProviderNotFound, "a retry does not pass")
}

func TestKeys_Provider(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	org := xdbID(1)
	for _, name := range []string{"", "inmem"} {
		p, err := f.keys.Provider(t.Context(), name, org, pb.AuthorityType_Root)
		require.NoError(t, err, name)
		assert.Same(t, f.prov, p.Provider, name)
		assert.Equal(t, "inmem", p.Name)
		assert.Equal(t, pb.KeyProviderKind_Software, p.Kind())
	}
	// a provider is named as the configuration names it, not by its
	// manufacturer and model
	for _, name := range []string{"AWSKMS", "inmem/inmem", "INMEM"} {
		_, err := f.keys.Provider(t.Context(), name, org, pb.AuthorityType_Root)
		require.ErrorIs(t, err, ca.ErrKeyProviderNotFound, name)
		assert.ErrorContains(t, err, name)
	}
}

// namedProvider is a crypto provider under a manufacturer and a type of its
// own, to tell several providers of a test apart
type namedProvider struct {
	cryptoprov.Provider
	manufacturer string
	kind         cryptoprov.ProviderType
}

func (p *namedProvider) Manufacturer() string {
	return p.manufacturer
}

func (p *namedProvider) Type() cryptoprov.ProviderType {
	return p.kind
}

// newKeyProvider returns a key provider of a crypto provider of its own
func newKeyProvider(t testing.TB, name string, kind cryptoprov.ProviderType, types, orgs []string) *ca.KeyProvider {
	t.Helper()
	prov := &namedProvider{
		Provider:     inmemcrypto.NewProvider(),
		manufacturer: "M-" + name,
		kind:         kind,
	}
	kp, err := ca.NewKeyProvider(name, "the "+name+" provider", prov, types, orgs)
	require.NoError(t, err)
	return kp
}

func TestNewKeyProvider(t *testing.T) {
	t.Parallel()
	prov := inmemcrypto.NewProvider()
	org := xdbID(7)

	kp, err := ca.NewKeyProvider(" root ", "offline tiers", prov, []string{"Root", "intermediate", "Root"}, []string{org.String(), " " + org.String()})
	require.NoError(t, err)
	assert.Equal(t, "root", kp.Name)
	assert.Equal(t, []pb.AuthorityType_Enum{pb.AuthorityType_Root, pb.AuthorityType_Intermediate}, kp.AuthorityTypes)
	assert.Equal(t, []uint64{org.UInt64()}, kp.Orgs)
	assert.Equal(t, &pb.KeyProvider{
		Name:           "root",
		Description:    "offline tiers",
		Kind:           pb.KeyProviderKind_Software,
		Manufacturer:   inmemcrypto.ProviderName,
		AuthorityTypes: []pb.AuthorityType_Enum{pb.AuthorityType_Root, pb.AuthorityType_Intermediate},
	}, kp.Pb())

	// what holds the keys is the manufacturer of the crypto provider, of
	// every kind: the one a key URI of the provider names
	for _, tc := range []struct {
		name string
		typ  cryptoprov.ProviderType
		kind pb.KeyProviderKind_Enum
	}{
		{
			name: "aws",
			typ:  cryptoprov.ProviderTypeAWS,
			kind: pb.KeyProviderKind_KMS,
		},
		{
			name: "gcp",
			typ:  cryptoprov.ProviderTypeGCP,
			kind: pb.KeyProviderKind_KMS,
		},
		{
			name: "token",
			typ:  cryptoprov.ProviderTypePKCS11,
			kind: pb.KeyProviderKind_PKCS11,
		},
	} {
		res := newKeyProvider(t, tc.name, tc.typ, nil, nil).Pb()
		assert.Equal(t, tc.kind, res.Kind, tc.name)
		assert.Equal(t, "M-"+tc.name, res.Manufacturer, tc.name)
	}
	// a provider that is described has none until its cloud is known
	assert.Empty(t, new(ca.KeyProvider).Manufacturer())

	assert.True(t, kp.Admits(org, pb.AuthorityType_Root))
	assert.True(t, kp.Admits(org, pb.AuthorityType_Unknown), "no type is asked for")
	assert.False(t, kp.Admits(org, pb.AuthorityType_Issuing))
	assert.False(t, kp.Admits(xdbID(8), pb.AuthorityType_Root))
	assert.False(t, kp.Admits(xdb.ID(0), pb.AuthorityType_Root), "a provider of some orgs admits no request without an org")

	open, err := ca.NewKeyProvider("any", "", prov, nil, nil)
	require.NoError(t, err)
	assert.Empty(t, open.Pb().AuthorityTypes)
	assert.True(t, open.Admits(xdbID(8), pb.AuthorityType_Shaken))
	assert.True(t, open.Admits(xdb.ID(0), pb.AuthorityType_Root))

	for _, tc := range []struct {
		name  string
		prov  cryptoprov.Provider
		types []string
		orgs  []string
		exp   string
	}{
		{name: " ", prov: prov, exp: "key provider name is required"},
		{name: strings.Repeat("n", 65), prov: prov, exp: "key provider name is longer than 64"},
		{name: "none", exp: "key provider none has no crypto provider"},
		{name: "types", prov: prov, types: []string{"Root", "Leaf"}, exp: "key provider types: invalid authority type: Leaf"},
		{name: "types", prov: prov, types: []string{"Unknown"}, exp: "key provider types: invalid authority type: Unknown"},
		{name: "orgs", prov: prov, orgs: []string{"acme"}, exp: "key provider orgs: invalid org ID: acme"},
		{name: "orgs", prov: prov, orgs: []string{"0"}, exp: "key provider orgs: invalid org ID: 0"},
	} {
		_, err := ca.NewKeyProvider(tc.name, "", tc.prov, tc.types, tc.orgs)
		require.Error(t, err, tc.exp)
		assert.Contains(t, err.Error(), tc.exp)
	}

	for kind, exp := range map[cryptoprov.ProviderType]pb.KeyProviderKind_Enum{
		cryptoprov.ProviderTypeAWS:      pb.KeyProviderKind_KMS,
		cryptoprov.ProviderTypeGCP:      pb.KeyProviderKind_KMS,
		cryptoprov.ProviderTypePKCS11:   pb.KeyProviderKind_PKCS11,
		cryptoprov.ProviderTypeInMemory: pb.KeyProviderKind_Software,
		cryptoprov.ProviderType("tpm"):  pb.KeyProviderKind_Unknown,
	} {
		assert.Equal(t, exp, newKeyProvider(t, "kind", kind, nil, nil).Kind(), string(kind))
	}
}

// names returns the names of the key providers the org can use, in the order
// of preference
func names(t testing.TB, keys *ca.Keys, orgID xdb.ID, typ pb.AuthorityType_Enum) []string {
	t.Helper()
	list, err := keys.Providers(t.Context(), orgID, typ)
	require.NoError(t, err)
	res := make([]string, 0, len(list))
	for _, p := range list {
		res = append(res, p.Name)
	}
	return res
}

// TestKeys_ProviderSelection covers the choice of the key provider of an
// issuer: the order of the list is the preference, and a provider that does
// not take the type or admit the org does not exist for the caller
func TestKeys_ProviderSelection(t *testing.T) {
	t.Parallel()
	acme, other := xdbID(11), xdbID(12)
	offline := []string{"Root", "Intermediate"}
	online := []string{"Issuing", "Shaken", "ShakenDelegated"}

	dedicated := newKeyProvider(t, "acme-hsm", cryptoprov.ProviderTypePKCS11, nil, []string{acme.String()})
	root := newKeyProvider(t, "root", cryptoprov.ProviderTypeAWS, offline, nil)
	issuing := newKeyProvider(t, "issuing", cryptoprov.ProviderTypeAWS, online, nil)
	software := newKeyProvider(t, ca.SoftwareKeyProvider, cryptoprov.ProviderTypeInMemory, nil, nil)
	keys, err := ca.NewKeys([]*ca.KeyProvider{dedicated, root, issuing, software}, nil)
	require.NoError(t, err)
	assert.Equal(t, []*ca.KeyProvider{dedicated, root, issuing, software}, keys.KeyProviders())

	assert.Equal(t, []string{"acme-hsm", "root", "issuing", "inmem"}, names(t, keys, acme, pb.AuthorityType_Unknown))
	assert.Equal(t, []string{"root", "issuing", "inmem"}, names(t, keys, other, pb.AuthorityType_Unknown))
	assert.Equal(t, []string{"acme-hsm", "root", "inmem"}, names(t, keys, acme, pb.AuthorityType_Root))
	assert.Equal(t, []string{"issuing", "inmem"}, names(t, keys, other, pb.AuthorityType_Shaken))

	for _, tc := range []struct {
		name string
		org  xdb.ID
		typ  pb.AuthorityType_Enum
		exp  string
	}{
		// the first of the list that admits the org and takes the type
		{org: acme, typ: pb.AuthorityType_Root, exp: "acme-hsm"},
		{org: acme, typ: pb.AuthorityType_Issuing, exp: "acme-hsm"},
		{org: other, typ: pb.AuthorityType_Root, exp: "root"},
		{org: other, typ: pb.AuthorityType_Intermediate, exp: "root"},
		{org: other, typ: pb.AuthorityType_Issuing, exp: "issuing"},
		{org: other, typ: pb.AuthorityType_ShakenDelegated, exp: "issuing"},
		// a named provider
		{name: "root", org: acme, typ: pb.AuthorityType_Root, exp: "root"},
		{name: "inmem", org: other, typ: pb.AuthorityType_Issuing, exp: "inmem"},
		{name: "acme-hsm", org: acme, typ: pb.AuthorityType_Shaken, exp: "acme-hsm"},
		// one that does not take the type, admit the org or exist
		{name: "root", org: acme, typ: pb.AuthorityType_Issuing},
		{name: "issuing", org: other, typ: pb.AuthorityType_Root},
		{name: "acme-hsm", org: other, typ: pb.AuthorityType_Root},
		{name: "acme-hsm", org: xdb.ID(0), typ: pb.AuthorityType_Root},
		{name: "nope", org: acme, typ: pb.AuthorityType_Root},
	} {
		p, err := keys.Provider(t.Context(), tc.name, tc.org, tc.typ)
		if tc.exp == "" {
			require.ErrorIs(t, err, ca.ErrKeyProviderNotFound, "%s for %s", tc.name, tc.typ)
			assert.EqualError(t, err, tc.name+": key provider not found", "the reason does not show")
			continue
		}
		require.NoError(t, err, "%s for %s", tc.name, tc.typ)
		assert.Equal(t, tc.exp, p.Name, "%q for %s of %d", tc.name, tc.typ, tc.org)
	}

	// software keys disabled: the software provider is not offered, and a
	// request that names it is told why
	keys.DisableSoftwareKeys()
	assert.Equal(t, []string{"root", "issuing"}, names(t, keys, other, pb.AuthorityType_Unknown))
	_, err = keys.Provider(t.Context(), ca.SoftwareKeyProvider, other, pb.AuthorityType_Issuing)
	assert.ErrorIs(t, err, ca.ErrSoftwareKeysDisabled)
	p, err := keys.Provider(t.Context(), "", other, pb.AuthorityType_Issuing)
	require.NoError(t, err)
	assert.Equal(t, "issuing", p.Name)

	// no provider takes the type
	only, err := ca.NewKeys([]*ca.KeyProvider{software, root}, nil)
	require.NoError(t, err)
	only.DisableSoftwareKeys()
	_, err = only.Provider(t.Context(), "", other, pb.AuthorityType_Issuing)
	require.ErrorIs(t, err, ca.ErrKeyProviderNotFound)
	assert.EqualError(t, err, "no key provider for Issuing: key provider not found")
	p, err = only.Provider(t.Context(), "", other, pb.AuthorityType_Root)
	require.NoError(t, err)
	assert.Equal(t, "root", p.Name, "the software provider is skipped")
}

func TestNewKeys_Duplicates(t *testing.T) {
	t.Parallel()
	a := newKeyProvider(t, "a", cryptoprov.ProviderTypeAWS, nil, nil)
	b := newKeyProvider(t, "b", cryptoprov.ProviderTypeAWS, nil, nil)

	_, err := ca.NewKeys([]*ca.KeyProvider{a, b, newKeyProvider(t, "a", cryptoprov.ProviderTypePKCS11, nil, nil)}, nil)
	assert.EqualError(t, err, "duplicate key provider name: a")

	// a key URI names its provider by manufacturer and model
	same, err := ca.NewKeyProvider("c", "", a.Provider, nil, nil)
	require.NoError(t, err)
	_, err = ca.NewKeys([]*ca.KeyProvider{a, b, same}, nil)
	assert.EqualError(t, err, "key providers a and c are the same crypto provider: M-a/inmem")

	_, err = ca.NewKeys([]*ca.KeyProvider{a, nil}, nil)
	assert.EqualError(t, err, "key provider is required")
	_, err = ca.NewKeys([]*ca.KeyProvider{{Name: "x"}}, nil)
	assert.EqualError(t, err, "key provider is required")
}

// TestKeys_ProvidersRace reads the providers from many goroutines, as the
// requests of a server do: the list does not change after NewKeys
func TestKeys_ProvidersRace(t *testing.T) {
	t.Parallel()
	org := xdbID(21)
	keys, err := ca.NewKeys([]*ca.KeyProvider{
		newKeyProvider(t, "root", cryptoprov.ProviderTypeAWS, []string{"Root"}, nil),
		newKeyProvider(t, "issuing", cryptoprov.ProviderTypeAWS, []string{"Issuing"}, []string{org.String()}),
	}, nil)
	require.NoError(t, err)

	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			typ := pb.AuthorityType_Root
			if i%2 == 1 {
				typ = pb.AuthorityType_Issuing
			}
			for range 200 {
				p, err := keys.Provider(t.Context(), "", org, typ)
				if assert.NoError(t, err) {
					assert.Contains(t, p.Pb().AuthorityTypes, typ)
				}
				list, err := keys.Providers(t.Context(), org, pb.AuthorityType_Unknown)
				assert.NoError(t, err)
				assert.Len(t, list, 2)
				// the result is the caller's: changing it changes nothing
				list[0] = nil
				assert.Len(t, keys.KeyProviders(), 2)
			}
		})
	}
	wg.Wait()
}

func TestKeys_ImportKey(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.MarshalECPrivateKey(key)
	require.NoError(t, err)
	keyPEM := pem.EncodeToMemory(&pem.Block{Type: "EC PRIVATE KEY", Bytes: der})
	other, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)

	signer, ref, err := f.keys.ImportKey(f.ctx, nil, "", keyPEM, "label", &key.PublicKey)
	require.NoError(t, err)
	assert.True(t, ca.PublicKeysEqual(&key.PublicKey, signer.Public()))
	assert.Equal(t, ca.SoftwareKeyProvider, ref.Provider)
	assert.Equal(t, "label", ref.KeyID)
	assert.NotEmpty(t, ref.Protected)

	_, _, err = f.keys.ImportKey(f.ctx, nil, "", keyPEM, "label", &other.PublicKey)
	assert.EqualError(t, err, "key does not match the certificate")
	_, _, err = f.keys.ImportKey(f.ctx, nil, "", nil, "label", &key.PublicKey)
	assert.EqualError(t, err, "key is required")
	_, _, err = f.keys.ImportKey(f.ctx, nil, "", []byte("junk"), "label", &key.PublicKey)
	assert.ErrorContains(t, err, "invalid key")
	_, _, err = f.keys.ImportKey(f.ctx, nil, "https://kms/key", nil, "label", &key.PublicKey)
	assert.EqualError(t, err, "invalid key URI")
	_, _, err = f.keys.ImportKey(f.ctx, nil, "pkcs11:manufacturer=inmem", nil, "label", &key.PublicKey)
	assert.ErrorContains(t, err, "invalid key URI")
	_, _, err = f.keys.ImportKey(f.ctx, nil, inmemURI(f.prov, "nope"), nil, "label", &key.PublicKey)
	assert.ErrorContains(t, err, "unable to load key")

	// a key by URI
	priv, err := f.prov.GenerateKey(t.Context(), &cryptoprov.GenerateKeyRequest{Label: "imported", Type: certutil.KeyTypeECDSA, Size: 256})
	require.NoError(t, err)
	keyID, _, err := f.prov.IdentifyKey(t.Context(), priv)
	require.NoError(t, err)
	uri := inmemURI(f.prov, keyID)
	signer, ref, err = f.keys.ImportKey(f.ctx, nil, uri, nil, "label", priv.(crypto.Signer).Public())
	require.NoError(t, err)
	assert.Equal(t, &ca.KeyRef{Provider: inmemcrypto.ProviderName, KeyID: uri}, ref)
	assert.True(t, ca.PublicKeysEqual(priv.(crypto.Signer).Public(), signer.Public()))
	_, _, err = f.keys.ImportKey(f.ctx, nil, uri, nil, "label", &other.PublicKey)
	assert.EqualError(t, err, "key does not match the certificate")

	// the inmem provider manages keys: a URI key is destroyed in it, and a
	// second destroy finds no key, which is what it was asked for
	row := &model.Issuer{ID: xdb.NewID(1)}
	ref.Apply(row)
	require.NoError(t, f.keys.Destroy(f.ctx, row))
	_, _, err = f.keys.ImportKey(f.ctx, nil, uri, nil, "label", priv.(crypto.Signer).Public())
	assert.ErrorContains(t, err, "unable to load key")
	assert.ErrorIs(t, err, cryptoprov.ErrKeyNotFound)
	assert.NoError(t, f.keys.Destroy(f.ctx, row))
	assert.NoError(t, f.keys.Destroy(f.ctx, &model.Issuer{KeyID: "trustyca/1/0/x"}), "a software key is destroyed by the row")
	assert.ErrorContains(t, f.keys.Destroy(f.ctx, &model.Issuer{ID: xdb.NewID(2), KeyID: "pkcs11:manufacturer=x"}), "invalid key URI of issuer 2")
	err = f.keys.Destroy(f.ctx, &model.Issuer{ID: xdb.NewID(3), KeyID: strings.Replace(uri, "manufacturer=inmem", "manufacturer=AWSKMS", 1)})
	assert.ErrorContains(t, err, "key provider of issuer 3")
	assert.ErrorIs(t, err, ca.ErrKeyProviderNotFound, "a retry does not pass")

	_, err = f.keys.KeyRefFromExport(f.ctx, f.kp, "label", []byte("  "))
	assert.EqualError(t, err, "exported key is empty")
}

func TestPublicKeysEqual(t *testing.T) {
	t.Parallel()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	assert.True(t, ca.PublicKeysEqual(&key.PublicKey, &key.PublicKey))
	assert.False(t, ca.PublicKeysEqual(&key.PublicKey, nil))
	assert.False(t, ca.PublicKeysEqual("x", &key.PublicKey))
	assert.False(t, ca.PublicKeysEqual(&key.PublicKey, "x"))
	_ = context.Background()
	_ = certutil.GetSubjectKeyID
}

func TestKeys_SoftwareKeysDisabled(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	dp, err := dataprotection.NewSymmetric([]byte(testDPSecret))
	require.NoError(t, err)
	keys := newKeys(t, dp, f.prov)
	keys.DisableSoftwareKeys()
	keyLabel := ca.KeyLabel(xdbID(1), xdbID(0), "NOSOFT")

	// the inmem provider exports key material: refused
	_, _, _, err = keys.Generate(f.ctx, f.kp, keyLabel, nil, &csr.CertificateRequest{CommonName: "x"})
	require.ErrorIs(t, err, ca.ErrSoftwareKeysDisabled)

	// a PEM key: refused before it is parsed
	root := testutils.NewTestCA(t, "No Software Root", nil)
	_, _, err = keys.ImportKey(f.ctx, nil, "", []byte(keyPEM(t, root.Key)), keyLabel, root.Cert.PublicKey)
	require.ErrorIs(t, err, ca.ErrSoftwareKeysDisabled)
	_, _, err = keys.ImportKey(f.ctx, nil, "", []byte("not a key"), keyLabel, root.Cert.PublicKey)
	require.ErrorIs(t, err, ca.ErrSoftwareKeysDisabled)

	// the wrapped key of a registered row still loads
	row := f.root(xdbID(1), xdbID(0), "SOFT_ROOT", nil)
	signer, err := keys.Signer(f.ctx, row)
	require.NoError(t, err)
	assert.NotNil(t, signer)

	// allowed by default
	_, _, _, err = f.keys.Generate(f.ctx, f.kp, keyLabel, nil, &csr.CertificateRequest{CommonName: "x"})
	require.NoError(t, err)
}
