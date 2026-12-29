package ca_test

import (
	"context"
	"crypto"
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keyFixture is two orgs with an authority each, where the row of the issuing
// CA of the first org names the key of the issuing CA of the second one
type keyFixture struct {
	*fixture
	org xdb.ID
	h   *hierarchy
	// row is the row of the issuer as the DB has it now
	row *model.Issuer
}

func newKeyFixture(t *testing.T) *keyFixture {
	t.Helper()
	f := newFixture(t)
	org, other := xdb.NewID(1), xdb.NewID(2)
	h := f.org(org)
	f.db.setIssuerKey(h.issuer.ID, f.org(other).issuer)
	row, err := f.db.GetIssuer(f.ctx, h.issuer.ID.UInt64())
	require.NoError(t, err)
	require.NotEqual(t, h.issuer.KeyProtected, row.KeyProtected, "the row has another key")
	return &keyFixture{
		fixture: f,
		org:     org,
		h:       h,
		row:     row,
	}
}

// TestRegistry_KeyNotOfCertificate covers an issuer whose row names a key that
// is not the one of its certificate: no lookup builds it, so it signs
// nothing, and it is built again when the row names its key
func TestRegistry_KeyNotOfCertificate(t *testing.T) {
	t.Parallel()

	lookups := map[string]func(f *keyFixture) error{
		"a request by its profile": func(f *keyFixture) error {
			res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: peerProfile})
			assert.Nil(f.t, res)
			return err
		},
		"a request by its row": func(f *keyFixture) error {
			res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: peerProfile, Issuer: f.row})
			assert.Nil(f.t, res)
			return err
		},
		"the issuer of a row": func(f *keyFixture) error {
			issuer, err := f.registry.Issuer(f.ctx, f.row)
			assert.Nil(f.t, issuer)
			return err
		},
		"the issuer of a key identifier": func(f *keyFixture) error {
			issuer, _, err := f.registry.IssuerBySKID(f.ctx, f.row.Skid)
			assert.Nil(f.t, issuer)
			return err
		},
		"the issuer of an OCSP request": func(f *keyFixture) error {
			crt, err := certutil.ParseFromPEM([]byte(f.row.Pem))
			require.NoError(f.t, err)
			// the SHA-1 of the key is the key identifier of the certificate
			issuer, _, err := f.registry.IssuerByKeyHash(f.ctx, crypto.SHA1, crt.SubjectKeyId)
			assert.Nil(f.t, issuer)
			return err
		},
	}
	for name, lookup := range lookups {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			f := newKeyFixture(t)
			built := f.registry.Len()

			err := lookup(f)
			require.ErrorIs(t, err, ca.ErrKeyNotOfCertificate)
			assert.ErrorContains(t, err, "unable to create issuer "+xdb.IDString(f.row.ID.UInt64()))
			assert.False(t, ca.IsProviderError(err), "it is not a failure of the provider, which a retry may pass")
			assert.Equal(t, built, f.registry.Len(), "the issuer is not kept")
			require.ErrorIs(t, lookup(f), ca.ErrKeyNotOfCertificate, "the next lookup fails as well")

			// the row names the key of the certificate again, and its writer
			// tells the registry, which may hold the row under its label
			f.db.setIssuerKey(f.row.ID, f.h.issuer)
			f.registry.InvalidateIssuer(f.row)
			res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: peerProfile})
			require.NoError(t, err)
			crt, _, err := res.Issuer.Sign(t.Context(), csr.SignRequest{
				Request: newCSR(t, "a.example.com"),
				Profile: res.ProfileName,
			})
			require.NoError(t, err)
			assert.Equal(t, f.h.issuer.Skid, certutil.GetAuthorityKeyID(crt))
		})
	}
}

// TestCrlPublisher_KeyNotOfCertificate covers the CRL of an issuer whose row
// names a key that is not the one of its certificate: none is signed, so none
// is stored and the number of the issuer stays, and the run of the other
// issuers goes on
func TestCrlPublisher_KeyNotOfCertificate(t *testing.T) {
	t.Parallel()

	// stored checks that the DB has no CRL of the issuer
	stored := func(t *testing.T, f *keyFixture) {
		t.Helper()
		_, err := f.db.GetCrl(f.ctx, f.row.Skid)
		require.Error(t, err, "no CRL is stored")
		row, err := f.db.GetIssuer(f.ctx, f.row.ID.UInt64())
		require.NoError(t, err)
		assert.Zero(t, row.CrlNumber, "the number of the issuer stays")
	}

	t.Run("one issuer", func(t *testing.T) {
		t.Parallel()
		f := newKeyFixture(t)
		pub := ca.NewCrlPublisher(f.db, f.registry)

		crl, published, err := pub.PublishCrl(f.ctx, f.row, true)
		require.ErrorIs(t, err, ca.ErrKeyNotOfCertificate)
		assert.Nil(t, crl)
		assert.False(t, published)
		stored(t, f)
	})

	t.Run("a run", func(t *testing.T) {
		t.Parallel()
		f := newKeyFixture(t)
		pub := ca.NewCrlPublisher(f.db, f.registry)

		res, err := pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{AllOrgs: true})
		require.NoError(t, err)
		assert.Equal(t, 1, res.Failed, "the issuer with the key of another one")
		assert.Zero(t, res.Skipped)
		require.Len(t, res.Crls, 3, "the two roots and the issuer of the other org")
		for _, crl := range res.Crls {
			assert.NotEqual(t, f.row.Skid, crl.Ikid)
		}
		stored(t, f)

		// the row names the key of the certificate again: the next run
		// publishes its CRL, with the first number
		f.db.setIssuerKey(f.row.ID, f.h.issuer)
		res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{AllOrgs: true})
		require.NoError(t, err)
		assert.Zero(t, res.Failed)
		require.Len(t, res.Crls, 1)
		assert.Equal(t, f.row.Skid, res.Crls[0].Ikid)
		assert.EqualValues(t, 1, res.Crls[0].CrlNumber)
		parseCRL(t, res.Crls[0], f.h.issuer)
	})
}

// movedKeys is a provider that keeps its keys and in which the reference of a
// key can come to name another key, as an alias of a KMS that is moved, or a
// key that gets a new version
type movedKeys struct {
	*keepingProvider
	mu sync.Mutex
	// moved has the ID of the key that a reference gives now
	moved map[string]string
	// gets counts the keys that were asked for
	gets int
}

// asked returns the number of the keys that the provider was asked for
func (p *movedKeys) asked() int {
	p.mu.Lock()
	defer p.mu.Unlock()
	return p.gets
}

// move makes the reference of the key of one URI give the key of another
// one; its own URI gives it its key back
func (p *movedKeys) move(t *testing.T, uri, to string) {
	t.Helper()
	id := func(uri string) string {
		_, id, ok := strings.Cut(uri, ";id=")
		require.True(t, ok, "a key URI: %s", uri)
		return id
	}
	p.mu.Lock()
	defer p.mu.Unlock()
	p.moved[id(uri)] = id(to)
}

func (p *movedKeys) GetKey(ctx context.Context, keyID string) (crypto.PrivateKey, error) {
	p.mu.Lock()
	p.gets++
	if to, ok := p.moved[keyID]; ok {
		keyID = to
	}
	p.mu.Unlock()
	return p.Provider.GetKey(ctx, keyID)
}

// TestRegistry_KeyReferenceMoved covers an issuer whose key reference comes
// to name another key in its provider, with no change of its row: it signs
// nothing while it does, and signs again when the reference names its key,
// with no invalidation: an issuer that is not built is not kept, and the
// failure of its build is remembered for a short time only
func TestRegistry_KeyReferenceMoved(t *testing.T) {
	t.Parallel()
	prov := &movedKeys{
		keepingProvider: &keepingProvider{Provider: inmemcrypto.NewProvider()},
		moved:           map[string]string{},
	}
	f := newFixtureOver(t, prov)
	advance := f.registry.ClockFailures()
	org := xdb.NewID(1)
	h := f.org(org)
	other := f.child(h.root, caProfile, org, xdb.ID(0), "L3", pb.AuthorityType_Issuing, nil)
	require.True(t, ca.IsKeyURI(h.issuer.KeyID), "the key stays in its provider")
	pub := ca.NewCrlPublisher(f.db, f.registry)
	resolve := func() (*ca.Resolution, error) {
		return f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: peerProfile})
	}

	prov.move(t, h.issuer.KeyID, other.KeyID)
	_, err := resolve()
	require.ErrorIs(t, err, ca.ErrKeyNotOfCertificate)
	_, published, err := pub.PublishCrl(f.ctx, h.issuer, true)
	require.ErrorIs(t, err, ca.ErrKeyNotOfCertificate)
	assert.False(t, published)
	_, err = f.db.GetCrl(f.ctx, h.issuer.Skid)
	require.Error(t, err, "no CRL is stored")

	// the other issuer has its key, and the root too
	crl, published, err := pub.PublishCrl(f.ctx, other, true)
	require.NoError(t, err)
	assert.True(t, published)
	parseCRL(t, crl, other)

	prov.move(t, h.issuer.KeyID, h.issuer.KeyID)
	// nothing tells the registry: it answers with the failure it remembers
	asked := prov.asked()
	_, err = resolve()
	require.ErrorIs(t, err, ca.ErrKeyNotOfCertificate)
	assert.Equal(t, asked, prov.asked(), "the provider is not asked for the key meanwhile")
	advance(ca.BuildFailureTTL + time.Second)
	res, err := resolve()
	require.NoError(t, err)
	crt, _, err := res.Issuer.Sign(t.Context(), csr.SignRequest{
		Request: newCSR(t, "a.example.com"),
		Profile: res.ProfileName,
	})
	require.NoError(t, err)
	assert.Equal(t, h.issuer.Skid, certutil.GetAuthorityKeyID(crt))
	crl, published, err = pub.PublishCrl(f.ctx, h.issuer, true)
	require.NoError(t, err)
	assert.True(t, published)
	assert.EqualValues(t, 1, crl.CrlNumber)
	parseCRL(t, crl, h.issuer)
}
