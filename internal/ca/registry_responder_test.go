package ca_test

import (
	"crypto"
	"crypto/x509"
	"math/big"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

const (
	// responderExpiry is the validity of the responder profile of the
	// fixtures (ocspProfileDef), and changedExpiry and laterExpiry the ones
	// of the definitions that replace it
	responderExpiry = 168 * time.Hour
	changedExpiry   = 336 * time.Hour
	laterExpiry     = 504 * time.Hour
	// otherResponder is the label of a second responder profile
	otherResponder = "ocsp2"
)

// responderDef is a responder profile with the label and the validity, for
// any issuer
func responderDef(label string, expiry time.Duration) *pb.CertProfile {
	def := ocspProfileDef(label)
	def.Expiry = expiry.String()
	return def
}

// responderRoot registers a root of the scope whose settings name the
// profile of its delegated OCSP responder; an empty name is a root without a
// responder
func (f *fixture) responderRoot(orgID, projectID xdb.ID, label, responder string) *model.Issuer {
	f.t.Helper()
	cfg := &pb.IssuerConfig{}
	if responder != "" {
		cfg.AllowedProfiles = []string{responder}
		cfg.DelegatedOcspProfile = responder
	}
	return f.root(orgID, projectID, label, cfg)
}

// responderCert returns the certificate of the delegated responder that the
// issuer of the row signs an OCSP response with
func responderCert(t *testing.T, issuer *authority.Issuer, row *model.Issuer) *x509.Certificate {
	t.Helper()
	der, err := issuer.SignOCSP(t.Context(), &authority.OCSPSignRequest{
		SerialNumber: big.NewInt(1),
		Status:       authority.OCSPStatusGood,
		IssuerHash:   crypto.SHA1,
	})
	require.NoError(t, err)
	issuerCert, err := certutil.ParseFromPEM([]byte(row.Pem))
	require.NoError(t, err)
	resp, err := ocsp.ParseResponse(der, issuerCert)
	require.NoError(t, err)
	require.NotNil(t, resp.Certificate, "a delegated responder certificate")
	return resp.Certificate
}

// validity returns the validity of the certificate in whole hours: the
// expiry of the profile it was issued with, without the backdate
func validity(crt *x509.Certificate) time.Duration {
	return crt.NotAfter.Sub(crt.NotBefore).Truncate(time.Hour)
}

// responderExpiryOf returns the validity of the responder profile the issuer
// was built with
func responderExpiryOf(t *testing.T, issuer *authority.Issuer, label string) time.Duration {
	t.Helper()
	p := issuer.Profile(label)
	require.NotNil(t, p, "the issuer has the profile of its responder")
	return p.Expiry.TimeDuration()
}

// sha256KeyHash returns the hash of the key of the issuer as an OCSP request
// with SHA-256 names it: a hash that finds an issuer in memory only
func sha256KeyHash(t *testing.T, row *model.Issuer) []byte {
	t.Helper()
	issuerCert, err := certutil.ParseFromPEM([]byte(row.Pem))
	require.NoError(t, err)
	der, err := ocsp.CreateRequest(issuerCert, issuerCert, &ocsp.RequestOptions{Hash: crypto.SHA256})
	require.NoError(t, err)
	req, err := ocsp.ParseRequest(der)
	require.NoError(t, err)
	return req.IssuerKeyHash
}

// TestRegistry_ResponderProfileChanged covers an issuer in memory when the
// profile of its delegated OCSP responder is replaced, or deleted and
// registered again, and the change is invalidated as the service does: the
// certificate of its responder is issued with the new definition, and the
// issuer is still the one of its key hash
func TestRegistry_ResponderProfileChanged(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name string
		// change replaces the profile of the org and invalidates it
		change func(f *fixture, org xdb.ID, current *model.CertificateProfile)
	}{
		{
			name: "replaced",
			change: func(f *fixture, org xdb.ID, _ *model.CertificateProfile) {
				f.profile(org, xdb.ID(0), responderDef(ocspProfile, changedExpiry))
				f.registry.InvalidateProfile(org, xdb.ID(0), ocspProfile)
			},
		},
		{
			name: "deleted and registered again",
			change: func(f *fixture, org xdb.ID, current *model.CertificateProfile) {
				deleted, err := f.db.DeleteProfile(f.ctx, org.UInt64(), current.ID.UInt64())
				require.NoError(f.t, err)
				require.EqualValues(f.t, 1, deleted)
				f.registry.InvalidateProfile(org, xdb.ID(0), ocspProfile)
				f.profile(org, xdb.ID(0), responderDef(ocspProfile, changedExpiry))
				f.registry.InvalidateProfile(org, xdb.ID(0), ocspProfile)
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			org := xdb.NewID(1)
			current := f.profile(org, xdb.ID(0), ocspProfileDef(ocspProfile))
			row := f.responderRoot(org, xdb.ID(0), responderLabel, ocspProfile)
			keyHash := sha256KeyHash(t, row)

			first, _, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
			require.NoError(t, err)
			former := responderCert(t, first, row)
			require.Equal(t, responderExpiry, validity(former))

			tc.change(f, org, current)

			issuer, found, err := f.registry.IssuerByKeyHash(f.ctx, crypto.SHA256, keyHash)
			require.NoError(t, err, "the issuer in memory still says which issuer the hash names")
			assert.Equal(t, row.ID.UInt64(), found.ID.UInt64())
			assert.NotSame(t, first, issuer, "the issuer is built again")
			changed := responderCert(t, issuer, row)
			assert.Equal(t, changedExpiry, validity(changed), "the responder has the new definition")
			assert.NotEqual(t, former.SerialNumber, changed.SerialNumber)
			assert.Equal(t, 1, f.registry.Len())

			// the issuer that was built again is kept
			again, _, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
			require.NoError(t, err)
			assert.Same(t, issuer, again)
		})
	}
}

// TestRegistry_ResponderProfileDeleted covers an issuer in memory whose
// responder profile is deleted: it does not sign with the former definition,
// it does not load, as on an instance that never had it in memory, and it
// loads again with the profile that is registered next
func TestRegistry_ResponderProfileDeleted(t *testing.T) {
	t.Parallel()
	const notLoaded = `delegated OCSP profile "ocsp" of issuer`
	f := newFixture(t)
	org := xdb.NewID(1)
	current := f.profile(org, xdb.ID(0), ocspProfileDef(ocspProfile))
	row := f.responderRoot(org, xdb.ID(0), responderLabel, ocspProfile)
	f.profile(org, xdb.ID(0), peerProfileDef(responderPeer, responderLabel, "1h"))
	keyHash := sha256KeyHash(t, row)
	req := &ca.ResolveRequest{OrgID: org, Profile: responderPeer}
	_, err := f.registry.Resolve(f.ctx, req)
	require.NoError(t, err)

	_, err = f.db.DeleteProfile(f.ctx, org.UInt64(), current.ID.UInt64())
	require.NoError(t, err)
	f.registry.InvalidateProfile(org, xdb.ID(0), ocspProfile)

	_, err = f.registry.Resolve(f.ctx, req)
	assert.ErrorContains(t, err, notLoaded)
	_, err = f.registry.Issuer(f.ctx, row)
	assert.ErrorContains(t, err, notLoaded)
	_, _, err = f.registry.IssuerBySKID(f.ctx, row.Skid)
	assert.ErrorContains(t, err, notLoaded)
	_, _, err = f.registry.IssuerByKeyHash(f.ctx, crypto.SHA256, keyHash)
	assert.ErrorContains(t, err, notLoaded, "the hash still names the issuer, which does not load")
	assert.NotErrorIs(t, err, ca.ErrIssuerNotFound)

	f.profile(org, xdb.ID(0), responderDef(ocspProfile, changedExpiry))
	f.registry.InvalidateProfile(org, xdb.ID(0), ocspProfile)
	issuer, _, err := f.registry.IssuerByKeyHash(f.ctx, crypto.SHA256, keyHash)
	require.NoError(t, err)
	assert.Equal(t, changedExpiry, responderExpiryOf(t, issuer, ocspProfile))
	res, err := f.registry.Resolve(f.ctx, req)
	require.NoError(t, err)
	assert.Same(t, issuer, res.Issuer)
}

// TestRegistry_InvalidateProfile_Issuers covers which issuers in memory an
// invalidation of a profile builds again: those whose settings name the label
// as their delegated OCSP responder and that resolve it in the scope of the
// invalidation. Every other issuer stays as it was built.
func TestRegistry_InvalidateProfile_Issuers(t *testing.T) {
	t.Parallel()
	// the issuers of the test, by their label
	const (
		// ofOrg is org-wide and has the org-wide profile
		ofOrg = "ORG"
		// ofProjectA is of the project that has a profile of its own
		ofProjectA = "PROJECT_A"
		// ofProjectB is of the project that has none: the org-wide profile
		ofProjectB = "PROJECT_B"
		// bound is org-wide and has the profile otherResponder, which binds
		// to it by its label and not to any issuer
		bound = "BOUND"
		// plain is org-wide and has no responder; the profile peerProfile
		// signs with it
		plain = "PLAIN"
		// ofOtherOrg is of another org and has the profile of that org
		ofOtherOrg = "OTHER_ORG"

		projectA = 201
		projectB = 202
	)
	labels := []string{ofOrg, ofProjectA, ofProjectB, bound, plain, ofOtherOrg}

	tests := []struct {
		name string
		// the scope and the label that are invalidated
		org, project uint64
		label        string
		// rebuilt are the labels of the issuers that are built again
		rebuilt []string
	}{
		{
			// the issuers of the projects resolve the label in the org when
			// their project has no profile under it; the one of a project
			// that has its own is built again too, with the same profile
			name:    "org-wide",
			org:     1,
			label:   ocspProfile,
			rebuilt: []string{ofOrg, ofProjectA, ofProjectB},
		},
		{
			name:    "of a project that has its own",
			org:     1,
			project: projectA,
			label:   ocspProfile,
			rebuilt: []string{ofProjectA},
		},
		{
			// a profile that is added over the org-wide one, or removed
			name:    "of a project that had none",
			org:     1,
			project: projectB,
			label:   ocspProfile,
			rebuilt: []string{ofProjectB},
		},
		{
			name:    "bound by the label of the issuer",
			org:     1,
			label:   otherResponder,
			rebuilt: []string{bound},
		},
		{
			// an org-wide issuer does not resolve its responder in a project
			name:    "of a project, for an org-wide issuer",
			org:     1,
			project: projectA,
			label:   otherResponder,
		},
		{
			name:  "a profile that signs certificates",
			org:   1,
			label: peerProfile,
		},
		{
			name:    "a profile that signs certificates in a project",
			org:     1,
			project: projectB,
			label:   peerProfile,
		},
		{
			name:  "a label that nothing has",
			org:   1,
			label: otherLabel,
		},
		{
			// the issuer without a responder names no profile
			name: "no label",
			org:  1,
		},
		{
			name:    "of another org",
			org:     2,
			label:   ocspProfile,
			rebuilt: []string{ofOtherOrg},
		},
		{
			name:    "of a project of another org",
			org:     2,
			project: projectA,
			label:   ocspProfile,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newFixture(t)
			org, otherOrg := xdb.NewID(1), xdb.NewID(2)
			noProject := xdb.ID(0)
			f.profile(org, noProject, ocspProfileDef(ocspProfile))
			f.profile(org, xdb.NewID(projectA), ocspProfileDef(ocspProfile))
			f.profile(otherOrg, noProject, ocspProfileDef(ocspProfile))
			boundDef := ocspProfileDef(otherResponder)
			boundDef.IssuerLabel = bound
			f.profile(org, noProject, boundDef)
			f.profile(org, noProject, peerProfileDef(peerProfile, plain, "1h"))
			rows := map[string]*model.Issuer{
				ofOrg:      f.responderRoot(org, noProject, ofOrg, ocspProfile),
				ofProjectA: f.responderRoot(org, xdb.NewID(projectA), ofProjectA, ocspProfile),
				ofProjectB: f.responderRoot(org, xdb.NewID(projectB), ofProjectB, ocspProfile),
				bound:      f.responderRoot(org, noProject, bound, otherResponder),
				plain:      f.responderRoot(org, noProject, plain, ""),
				ofOtherOrg: f.responderRoot(otherOrg, noProject, ofOtherOrg, ocspProfile),
			}
			built := map[string]*authority.Issuer{}
			for _, label := range labels {
				issuer, err := f.registry.Issuer(f.ctx, rows[label])
				require.NoError(t, err, label)
				built[label] = issuer
			}
			_, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: peerProfile})
			require.NoError(t, err)
			require.Equal(t, len(labels), f.registry.Len())

			f.registry.InvalidateProfile(xdb.NewID(tc.org), xdb.NewID(tc.project), tc.label)

			var rebuilt []string
			for _, label := range labels {
				issuer, err := f.registry.Issuer(f.ctx, rows[label])
				require.NoError(t, err, label)
				if issuer != built[label] {
					rebuilt = append(rebuilt, label)
				}
			}
			assert.Equal(t, tc.rebuilt, rebuilt, "the issuers that are built again")
			assert.Equal(t, len(labels), f.registry.Len())
		})
	}
}

// TestRegistry_ResponderProfile_ProjectOverOrg covers the issuer of a project
// while its project gets a responder profile of its own under the label of
// the org-wide one, and loses it again: each change of what the label
// resolves to in the project reaches the issuer in memory
func TestRegistry_ResponderProfile_ProjectOverOrg(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	org, project := xdb.NewID(1), xdb.NewID(201)
	noProject := xdb.ID(0)
	f.profile(org, noProject, ocspProfileDef(ocspProfile))
	row := f.responderRoot(org, project, responderLabel, ocspProfile)
	orgWide := f.responderRoot(org, noProject, "ORG_WIDE", ocspProfile)
	expiry := func(row *model.Issuer) time.Duration {
		t.Helper()
		issuer, err := f.registry.Issuer(f.ctx, row)
		require.NoError(t, err)
		return responderExpiryOf(t, issuer, ocspProfile)
	}
	require.Equal(t, responderExpiry, expiry(row))
	require.Equal(t, responderExpiry, expiry(orgWide))

	// the project gets its own, which hides the org-wide one from it only
	own := f.profile(org, project, responderDef(ocspProfile, changedExpiry))
	f.registry.InvalidateProfile(org, project, ocspProfile)
	assert.Equal(t, changedExpiry, expiry(row))
	assert.Equal(t, responderExpiry, expiry(orgWide))

	// the org-wide one changes: not for the project
	f.profile(org, noProject, responderDef(ocspProfile, laterExpiry))
	f.registry.InvalidateProfile(org, noProject, ocspProfile)
	assert.Equal(t, changedExpiry, expiry(row))
	assert.Equal(t, laterExpiry, expiry(orgWide))

	// the project loses its own: the org-wide one takes its place
	_, err := f.db.DeleteProfile(f.ctx, org.UInt64(), own.ID.UInt64())
	require.NoError(t, err)
	f.registry.InvalidateProfile(org, project, ocspProfile)
	assert.Equal(t, laterExpiry, expiry(row))
	assert.Equal(t, laterExpiry, expiry(orgWide))
}

// TestRegistry_ResponderProfileDuringBuild covers a lookup that builds an
// issuer while the profile of its responder is replaced and invalidated: the
// lookup, which ran beside the change, gets the issuer it built with the
// profile it read. That invalidation found no issuer in memory and does not
// reach the one that is added after it; the next invalidation of the profile
// does.
func TestRegistry_ResponderProfileDuringBuild(t *testing.T) {
	t.Parallel()
	noProject := xdb.ID(0)
	f := newHeldFixture(t)
	row := f.responder()
	var issuer *authority.Issuer
	var err error
	f.held.during(t, readFindProfile, ocspProfile, func() {
		issuer, err = f.registry.Issuer(f.ctx, row)
	}, func() {
		f.profile(f.org, noProject, responderDef(ocspProfile, changedExpiry))
		f.registry.InvalidateProfile(f.org, noProject, ocspProfile)
	})
	require.NoError(t, err)
	assert.Equal(t, responderExpiry, responderExpiryOf(t, issuer, ocspProfile), "the issuer the lookup built")

	f.registry.InvalidateProfile(f.org, noProject, ocspProfile)
	again, err := f.registry.Issuer(f.ctx, row)
	require.NoError(t, err)
	assert.Equal(t, changedExpiry, responderExpiryOf(t, again, ocspProfile))
	assert.Equal(t, 2, f.builds(), "the issuer was built again once")
}

// TestRegistry_ResponderProfileRace runs the lookups of two issuers against
// the changes of the profile of their responder by one writer, as the changes
// of the profiles of an org are serialized. Once an invalidation has
// returned, no lookup returns an issuer that was in memory when it ran. A
// lookup that builds an issuer beside a change may still add one with the
// former definition after the invalidation, so the definition is checked once
// the lookups are over.
func TestRegistry_ResponderProfileRace(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	org, project := xdb.NewID(1), xdb.NewID(201)
	noProject := xdb.ID(0)
	f.profile(org, noProject, ocspProfileDef(ocspProfile))
	rows := []*model.Issuer{
		f.responderRoot(org, noProject, responderLabel, ocspProfile),
		f.responderRoot(org, project, "OF_PROJECT", ocspProfile),
	}
	f.profile(org, noProject, peerProfileDef(responderPeer, responderLabel, "1h"))
	keyHash := sha256KeyHash(t, rows[0])
	// current returns the issuers of the rows as a lookup finds them
	current := func() []*authority.Issuer {
		res := make([]*authority.Issuer, len(rows))
		for i, row := range rows {
			issuer, err := f.registry.Issuer(f.ctx, row)
			require.NoError(t, err)
			res[i] = issuer
		}
		return res
	}
	current()

	const (
		readers = 8
		// the writer makes up to rounds changes, for as long as budget: with
		// one or two CPUs and the race detector a round takes much longer
		rounds = 200
		budget = 2 * time.Second
	)
	stop := make(chan struct{})
	stopped := func() bool {
		select {
		case <-stop:
			return true
		default:
			return false
		}
	}
	var wg sync.WaitGroup
	for i := range readers {
		wg.Go(func() {
			for !stopped() {
				var err error
				switch i % 4 {
				case 0:
					_, err = f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: responderPeer})
				case 1:
					_, _, err = f.registry.IssuerBySKID(f.ctx, rows[1].Skid)
				case 2:
					_, _, err = f.registry.IssuerByKeyHash(f.ctx, crypto.SHA256, keyHash)
				default:
					_, err = f.registry.Issuer(f.ctx, rows[i%len(rows)])
				}
				if !assert.NoError(t, err) {
					return
				}
			}
		})
	}
	// the invalidations of other requests of the org
	wg.Go(func() {
		for !stopped() {
			f.registry.InvalidateProfile(org, noProject, responderPeer)
			f.registry.InvalidateProfile(org, project, otherLabel)
			runtime.Gosched()
		}
	})
	var once sync.Once
	finish := func() {
		once.Do(func() {
			close(stop)
			wg.Wait()
		})
	}
	defer finish()

	expiries := []time.Duration{changedExpiry, responderExpiry}
	deadline := time.Now().Add(budget)
	for round := 0; round < rounds && time.Now().Before(deadline); round++ {
		before := current()
		f.profile(org, noProject, responderDef(ocspProfile, expiries[round%len(expiries)]))
		f.registry.InvalidateProfile(org, noProject, ocspProfile)
		for i, issuer := range current() {
			require.NotSame(t, before[i], issuer, "round %d: issuer %d was in memory when its responder profile was invalidated", round, i)
		}
		_, found, err := f.registry.IssuerByKeyHash(f.ctx, crypto.SHA256, keyHash)
		require.NoError(t, err, "round %d: the hash names the issuer", round)
		require.Equal(t, rows[0].ID.UInt64(), found.ID.UInt64())
	}

	// without a lookup beside it, the last change is the one of every issuer
	finish()
	f.profile(org, noProject, responderDef(ocspProfile, laterExpiry))
	f.registry.InvalidateProfile(org, noProject, ocspProfile)
	for i, issuer := range current() {
		assert.Equal(t, csr.Duration(laterExpiry), issuer.Profile(ocspProfile).Expiry, "issuer %d", i)
	}
}
