package ca_test

import (
	"context"
	"crypto"
	"crypto/x509"
	"strings"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/crypto11"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The key provider `hsm` of the local stack, and of the offline instance of
// the container suite, is a PKCS#11 token: the SoftHSM of `make hsmconfig`.
// A token has its keys by an ID and a label, of which the URI of a key has the
// ID, and it stays between the runs: so what Keys does with the keys of a
// provider is run on one. The tests are skipped without the fixture and
// required in CI (testutils.RequireSoftHSM), and each removes the keys it made.

const (
	softHSMManufacturer = "SoftHSM"
	// the attribute of a key URI that names a key by its label
	keyURIObject = ";object="
)

// newSoftHSMFixture is newFixture over the token of the fixture
func newSoftHSMFixture(t *testing.T) *fixture {
	t.Helper()
	prov, err := crypto11.ConfigureFromFile(testutils.RequireSoftHSM(t))
	require.NoError(t, err)
	// after the registry of the fixture, which is closed first
	t.Cleanup(func() { assert.NoError(t, prov.Close()) })
	f := newFixtureOver(t, prov)
	require.Equal(t, softHSMManufacturer, f.kp.Manufacturer())
	return f
}

// discard destroys the keys of the issuers when the test ends, unless the
// test did
func (f *fixture) discard(rows ...*model.Issuer) {
	f.t.Helper()
	f.t.Cleanup(func() {
		for _, row := range rows {
			if _, err := f.keys.Signer(context.Background(), row); err != nil {
				continue
			}
			assert.NoError(f.t, f.keys.Destroy(context.Background(), row), row.Label)
		}
	})
}

// tokenKey makes a key in the token under the label, as `hsm-tool` or
// `xpkitui` do for an issuer that is imported, and returns its signer and
// its URI. The key is destroyed when the test ends.
func (f *fixture) tokenKey(label string) (crypto.Signer, string) {
	f.t.Helper()
	priv, err := f.prov.GenerateKey(f.ctx, &cryptoprov.GenerateKeyRequest{
		Label: label,
		Type:  certutil.KeyTypeECDSA,
		Size:  256,
	})
	require.NoError(f.t, err)
	keyID, _, err := f.prov.IdentifyKey(f.ctx, priv)
	require.NoError(f.t, err)
	f.t.Cleanup(func() {
		km, ok := f.prov.(cryptoprov.KeyManager)
		require.True(f.t, ok)
		assert.NoError(f.t, km.DestroyKey(context.Background(), keyID))
	})
	uri, _, err := f.prov.ExportKey(f.ctx, keyID)
	require.NoError(f.t, err)
	require.True(f.t, ca.IsKeyURI(uri), uri)
	signer, ok := priv.(crypto.Signer)
	require.True(f.t, ok)
	return signer, uri
}

// labelInToken returns the label the token has for the key of the URI
func (f *fixture) labelInToken(uri string) string {
	f.t.Helper()
	priv, err := cryptoprov.LoadPrivateKeyFrom(f.ctx, f.prov, uri)
	require.NoError(f.t, err)
	_, label, err := f.prov.IdentifyKey(f.ctx, priv)
	require.NoError(f.t, err)
	return label
}

// assertInToken checks the reference of an issuer whose key the token keeps
func (f *fixture) assertInToken(row *model.Issuer) {
	f.t.Helper()
	assert.Equal(f.t, softHSMManufacturer, row.KeyProvider)
	assert.True(f.t, ca.IsKeyURI(row.KeyID), row.KeyID)
	assert.Empty(f.t, row.KeyProtected, "the key does not leave the token")
	assert.Equal(f.t, ca.KeyLabel(row.OrgID, row.ProjectID, row.Label), f.labelInToken(row.KeyID))
}

// TestKeys_SoftHSM_Hierarchy makes what the offline instance keeps in its
// token: a root and an L1 CA, which signs
func TestKeys_SoftHSM_Hierarchy(t *testing.T) {
	f := newSoftHSMFixture(t)
	org, project := xdbID(2301), xdbID(2302)

	f.profile(org, project, caProfileDefWithPathLen(caProfile, rootLabel, 1))
	root := f.root(org, project, rootLabel, nil)
	f.discard(root)
	f.assertInToken(root)

	l1 := f.child(root, caProfile, org, project, "L1", pb.AuthorityType_Intermediate, nil)
	f.discard(l1)
	f.assertInToken(l1)
	assert.NotEqual(t, root.KeyID, l1.KeyID)

	rootCert, err := certutil.ParseFromPEM([]byte(root.Pem))
	require.NoError(t, err)
	l1Cert, err := certutil.ParseFromPEM([]byte(l1.Pem))
	require.NoError(t, err)
	require.NoError(t, l1Cert.CheckSignatureFrom(rootCert), "the key of the root in the token signed the L1 CA")

	// the L1 CA signs with its key in the token: the registry builds it from
	// its row, and compares the key with its certificate
	f.profile(org, project, peerProfileDef(peerProfile, "L1", "1h"))
	res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{
		OrgID:     org,
		ProjectID: project,
		Profile:   peerProfile,
	})
	require.NoError(t, err)
	assert.Equal(t, l1.ID.UInt64(), res.Row.ID.UInt64())
	leaf, _, err := res.Issuer.Sign(t.Context(), csr.SignRequest{Request: newCSR(t, "leaf"), Profile: res.ProfileName})
	require.NoError(t, err)
	require.NoError(t, leaf.CheckSignatureFrom(l1Cert))

	// a process that starts later finds the keys by the rows
	dp, err := dataprotection.NewSymmetric([]byte(testDPSecret))
	require.NoError(t, err)
	restarted := newKeys(t, dp, f.prov)
	for _, row := range []*model.Issuer{root, l1} {
		signer, err := restarted.Signer(f.ctx, row)
		require.NoError(t, err, row.Label)
		crt, err := certutil.ParseFromPEM([]byte(row.Pem))
		require.NoError(t, err)
		assert.True(t, ca.PublicKeysEqual(signer.Public(), crt.PublicKey), row.Label)
	}
}

// TestKeys_SoftHSM_MLDSA makes a root with a post-quantum key, which the
// SoftHSM of the fixture has and the KMS emulator has not
func TestKeys_SoftHSM_MLDSA(t *testing.T) {
	f := newSoftHSMFixture(t)
	org := xdbID(2311)
	profile, err := pbconv.ProfileFromPb(rootProfileDef(rootProfile))
	require.NoError(t, err)

	m, err := f.keys.NewRootIssuer(f.ctx, &ca.IssuerRequest{
		OrgID:    org,
		Label:    "PQ",
		Type:     pb.AuthorityType_Root,
		Subject:  &csr.X509Subject{CommonName: "PQ Root"},
		KeySpec:  &pb.KeySpec{Algo: ca.KeyAlgoMLDSA, Size: 65},
		Provider: f.kp,
	}, rootProfile, profile)
	require.NoError(t, err)
	f.discard(m)
	f.assertInToken(m)

	crt, err := certutil.ParseFromPEM([]byte(m.Pem))
	require.NoError(t, err)
	assert.Equal(t, x509.MLDSA65, crt.SignatureAlgorithm)
	require.NoError(t, crt.CheckSignatureFrom(crt))
}

// TestKeys_SoftHSM_Import imports an issuer whose key was made in the token
// by another tool, by the URI of the key, and only in the scope its label in
// the token names
func TestKeys_SoftHSM_Import(t *testing.T) {
	f := newSoftHSMFixture(t)
	org, other, none := xdbID(2321), xdbID(2322), xdb.ID(0)
	importKey := func(orgID xdb.ID, uri, cert string) (*model.Issuer, error) {
		return f.keys.ImportIssuer(f.ctx, &ca.ImportRequest{
			OrgID:       orgID,
			Label:       "BYO",
			Type:        pb.AuthorityType_Root,
			Certificate: cert,
			KeyURI:      uri,
		})
	}

	signer, uri := f.tokenKey(ca.KeyLabel(org, none, "BYO"))
	cert := newSelfSignedCA(t, signer, "Imported Root")
	m, err := importKey(org, uri, cert)
	require.NoError(t, err)
	assert.Equal(t, uri, m.KeyID)
	assert.Equal(t, softHSMManufacturer, m.KeyProvider)
	assert.Empty(t, m.KeyProtected)

	// it signs as an issuer that was made here
	crt, err := certutil.ParseFromPEM([]byte(cert))
	require.NoError(t, err)
	row, err := f.db.RegisterIssuer(f.ctx, m, model.NewRootCertificate(crt, org, pb.Trust_Private, m.Pem))
	require.NoError(t, err)
	f.profile(org, none, peerProfileDef(peerProfile, "BYO", "1h"))
	res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: peerProfile})
	require.NoError(t, err)
	assert.Equal(t, row.ID.UInt64(), res.Row.ID.UInt64())
	leaf, _, err := res.Issuer.Sign(t.Context(), csr.SignRequest{Request: newCSR(t, "leaf"), Profile: res.ProfileName})
	require.NoError(t, err)
	require.NoError(t, leaf.CheckSignatureFrom(crt))

	// the row has the reference that the token reports: what else the URI
	// of the caller says is not kept
	labelled, err := importKey(org, uri+keyURIObject+ca.KeyLabel(other, none, "BYO"), cert)
	require.NoError(t, err)
	assert.Equal(t, uri, labelled.KeyID)

	// the key of another org, by its URI
	_, err = importKey(other, uri, cert)
	require.ErrorIs(t, err, ca.ErrKeyNotInScope)

	// the label that the caller writes in the URI is not the one of the key
	require.NotContains(t, uri, keyURIObject)
	_, err = importKey(other, uri+keyURIObject+ca.KeyLabel(other, none, "BYO"), cert)
	require.ErrorIs(t, err, ca.ErrKeyNotInScope)

	// a key that the token does not have has the same answer
	_, id, ok := strings.Cut(uri, ";id=")
	require.True(t, ok, uri)
	id, _, _ = strings.Cut(id, ";")
	_, missing := importKey(other, strings.Replace(uri, ";id="+id, ";id=00"+id, 1), cert)
	require.ErrorIs(t, missing, ca.ErrKeyNotInScope)
	assert.Equal(t, err.Error(), missing.Error())
}

// TestKeys_SoftHSM_Destroy removes the key of an issuer from the token
func TestKeys_SoftHSM_Destroy(t *testing.T) {
	f := newSoftHSMFixture(t)
	org := xdbID(2331)
	root := f.root(org, xdb.ID(0), rootLabel, nil)
	f.discard(root)
	kept := f.root(xdbID(2332), xdb.ID(0), rootLabel, nil)
	f.discard(kept)

	_, err := f.keys.Signer(f.ctx, root)
	require.NoError(t, err)
	require.NoError(t, f.keys.Destroy(f.ctx, root))

	// the token has the key no more, and says so in the way the check of the
	// scope of a key tells a key that is not there from a token that fails
	_, err = f.keys.Signer(f.ctx, root)
	require.ErrorIs(t, err, cryptoprov.ErrKeyNotFound, "a destroyed key does not sign")
	// and the key of another issuer stays
	_, err = f.keys.Signer(f.ctx, kept)
	require.NoError(t, err)
}
