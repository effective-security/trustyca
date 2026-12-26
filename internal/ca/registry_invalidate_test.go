package ca_test

import (
	"context"
	"encoding/json"
	"runtime"
	"sync"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// the reads of the registry that heldDb counts and holds
	readFindIssuer      = "FindIssuer"
	readFindProfile     = "FindProfile"
	readGetIssuerBySKID = "GetIssuerBySKID"

	// responderLabel is the label of the issuer of heldFixture.responder,
	// and responderPeer the profile that signs with it
	responderLabel = "RESPONDER"
	responderPeer  = "responder-peer"
	// otherLabel is a label that nothing has: what is invalidated under it
	// is something else of its org
	otherLabel = "other"
	// burstSize is the number of lookups of a burst
	burstSize = 32
	// parkTimeout bounds the wait for the lookups of a burst to wait for
	// the build
	parkTimeout = 10 * time.Second
)

// heldDb is the fake DB that counts the reads of the registry by method and
// argument (the label, or the key identifier) and can make some of them wait
// once they have their rows, so that a test commits a change and invalidates
// it before the lookups do anything with what they read
type heldDb struct {
	*fakeDb

	mu    sync.Mutex
	reads map[string]int
	// held are the reads that wait, nil for none
	held *heldReads
}

// heldReads are the next reads of a method with an argument, which wait
// once they have their rows
type heldReads struct {
	read string
	// left is the number of reads that do not wait yet
	left int
	// all is closed when every read waits; they return after release is
	// closed
	all     chan struct{}
	release chan struct{}
}

func readKey(method, arg string) string {
	return method + "/" + arg
}

// read counts the read and waits when it is one to hold
func (d *heldDb) read(method, arg string) {
	key := readKey(method, arg)
	d.mu.Lock()
	d.reads[key]++
	h := d.held
	waits := h != nil && h.read == key && h.left > 0
	if waits {
		h.left--
		if h.left == 0 {
			close(h.all)
		}
	}
	d.mu.Unlock()
	if waits {
		<-h.release
	}
}

// count returns the number of reads of the method with the argument
func (d *heldDb) count(method, arg string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reads[readKey(method, arg)]
}

// hold makes the next n reads of the method with the argument wait
func (d *heldDb) hold(n int, method, arg string) *heldReads {
	h := &heldReads{
		read:    readKey(method, arg),
		left:    n,
		all:     make(chan struct{}),
		release: make(chan struct{}),
	}
	d.mu.Lock()
	d.held = h
	d.mu.Unlock()
	return h
}

func (d *heldDb) FindIssuer(ctx context.Context, orgID, projectID uint64, label string) (*model.Issuer, error) {
	m, err := d.fakeDb.FindIssuer(ctx, orgID, projectID, label)
	d.read(readFindIssuer, label)
	return m, err
}

func (d *heldDb) GetIssuerBySKID(ctx context.Context, skid string) (*model.Issuer, error) {
	m, err := d.fakeDb.GetIssuerBySKID(ctx, skid)
	d.read(readGetIssuerBySKID, skid)
	return m, err
}

func (d *heldDb) FindProfile(ctx context.Context, orgID, projectID uint64, label string) (*model.CertificateProfile, error) {
	m, err := d.fakeDb.FindProfile(ctx, orgID, projectID, label)
	d.read(readFindProfile, label)
	return m, err
}

// during runs the lookup and, after its read of the method with the
// argument has the row and before the lookup goes on with it, the change:
// what another request commits and invalidates while the lookup is on its way
func (d *heldDb) during(t *testing.T, method, arg string, lookup, change func()) {
	t.Helper()
	h := d.hold(1, method, arg)
	done := make(chan struct{})
	go func() {
		defer close(done)
		lookup()
	}()
	select {
	case <-h.all:
	case <-done:
		require.FailNow(t, "the lookup did not read", "%s %s", method, arg)
	}
	func() {
		// also when the change fails the test
		defer close(h.release)
		change()
	}()
	<-done
}

// heldFixture is a fixture with the authority of an org and a cold registry
// over a DB whose reads can be held
type heldFixture struct {
	*fixture
	org      xdb.ID
	h        *hierarchy
	held     *heldDb
	registry *ca.Registry
}

func newHeldFixture(t *testing.T) *heldFixture {
	t.Helper()
	f := newFixture(t)
	org := xdb.NewID(1)
	h := f.org(org)
	held := &heldDb{
		fakeDb: f.db,
		reads:  map[string]int{},
	}
	return &heldFixture{
		fixture:  f,
		org:      org,
		h:        h,
		held:     held,
		registry: ca.NewRegistry(held, f.keys, ca.Options{}),
	}
}

// setStatus stores the status of the issuing CA and invalidates it, as the
// operation that commits the change does
func (f *heldFixture) setStatus(status pb.IssuerStatus_Enum) *model.Issuer {
	f.t.Helper()
	updated, err := f.db.UpdateIssuer(f.ctx, &query.UpdateIssuerRequest{
		ID:     f.h.issuer.ID.UInt64(),
		OrgID:  f.org.UInt64(),
		Status: status,
	})
	require.NoError(f.t, err)
	f.registry.InvalidateIssuer(updated)
	return updated
}

// responder registers an issuer of the org with a delegated OCSP responder
// and a profile that signs with it. The registry reads the profile of the
// responder once for each build of the issuer, so the reads count the builds
// (builds), and a read that waits is a build in progress.
func (f *heldFixture) responder() *model.Issuer {
	f.t.Helper()
	f.profile(f.org, xdb.ID(0), ocspProfileDef(ocspProfile))
	row := f.root(f.org, xdb.ID(0), responderLabel, &pb.IssuerConfig{
		AllowedProfiles:      []string{ocspProfile},
		DelegatedOcspProfile: ocspProfile,
	})
	f.profile(f.org, xdb.ID(0), peerProfileDef(responderPeer, responderLabel, "1h"))
	return row
}

// builds returns the number of builds of the issuer of responder
func (f *heldFixture) builds() int {
	return f.held.count(readFindProfile, ocspProfile)
}

// resolve returns the issuer of responder for a request
func (f *heldFixture) resolve() (*authority.Issuer, error) {
	res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: responderPeer})
	if err != nil {
		return nil, err
	}
	return res.Issuer, nil
}

// burst starts n requests for the issuer of responder, which is not in
// memory, and returns once one of them builds it and the others wait for the
// build. The build ends after release is closed; wait returns the issuers
// and the errors of the requests then.
func (f *heldFixture) burst(row *model.Issuer, n int) (release chan struct{}, wait func() ([]*authority.Issuer, []error)) {
	f.t.Helper()
	h := f.held.hold(1, readFindProfile, ocspProfile)
	issuers := make([]*authority.Issuer, n)
	errs := make([]error, n)
	var wg sync.WaitGroup
	for i := range n {
		wg.Go(func() {
			issuers[i], errs[i] = f.resolve()
		})
	}
	<-h.all
	if !assert.Eventually(f.t, func() bool {
		return f.registry.Waiting(row.ID) == n-1
	}, parkTimeout, time.Millisecond, "every other request waits for the build") {
		close(h.release)
		wg.Wait()
		f.t.FailNow()
	}
	return h.release, func() ([]*authority.Issuer, []error) {
		wg.Wait()
		return issuers, errs
	}
}

// TestRegistry_InvalidateDuringLookup covers a lookup that read its row
// before another request committed a change of it and invalidated it: what
// the lookup read is returned to its caller, and is not kept in memory, so
// the next lookup finds what the change stored
func TestRegistry_InvalidateDuringLookup(t *testing.T) {
	t.Parallel()
	noProject := xdb.ID(0)

	t.Run("renewed label", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		var read *model.Issuer
		var err error
		var next model.Issuer
		f.held.during(t, readFindIssuer, issuerLabel, func() {
			read, err = f.registry.FindIssuer(f.ctx, f.org, noProject, issuerLabel)
		}, func() {
			// the renewal: the issuer is archived, another one has its
			// label, and both are invalidated
			f.db.setIssuerStatus(f.h.issuer.ID, pb.IssuerStatus_Archived)
			next = *f.root(f.org, noProject, "NEXT", nil)
			f.db.relabelIssuer(next.ID, issuerLabel)
			next.Label = issuerLabel
			f.registry.InvalidateIssuer(f.h.issuer)
			f.registry.InvalidateIssuer(&next)
		})
		require.NoError(t, err)
		assert.Equal(t, f.h.issuer.ID.UInt64(), read.ID.UInt64(), "the lookup returns the issuer it read")

		row, err := f.registry.FindIssuer(f.ctx, f.org, noProject, issuerLabel)
		require.NoError(t, err)
		assert.Equal(t, next.ID.UInt64(), row.ID.UInt64(), "the label is the one of the new issuer")
		res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: peerProfile})
		require.NoError(t, err)
		assert.Equal(t, next.ID.UInt64(), res.Row.ID.UInt64())
		assert.Equal(t, next.Skid, res.Issuer.SubjectKID(), "the new issuer signs")

		// the new issuer is kept
		f.db.ResetCalls()
		_, err = f.registry.FindIssuer(f.ctx, f.org, noProject, issuerLabel)
		require.NoError(t, err)
		assert.Equal(t, 0, f.db.Calls(readFindIssuer))
	})

	t.Run("built issuer", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		var res *ca.Resolution
		var err error
		f.held.during(t, readFindIssuer, issuerLabel, func() {
			res, err = f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: peerProfile})
		}, func() {
			f.setStatus(pb.IssuerStatus_Archived)
		})
		require.NoError(t, err, "the request signs with the issuer it read")
		assert.Equal(t, pb.IssuerStatus_Active, res.Row.Status)
		assert.Equal(t, 0, f.registry.Len(), "the issuer built from the row is not kept")

		// the lookup of OCSP and of the CRL finds the row of the change
		_, row, err := f.registry.IssuerBySKID(f.ctx, f.h.issuer.Skid)
		require.NoError(t, err)
		assert.Equal(t, pb.IssuerStatus_Archived, row.Status)
		_, err = f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: peerProfile})
		assert.ErrorIs(t, err, ca.ErrIssuerNotActive)
	})

	t.Run("issuer by key identifier", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		var read *model.Issuer
		var err error
		f.held.during(t, readGetIssuerBySKID, f.h.issuer.Skid, func() {
			_, read, err = f.registry.IssuerBySKID(f.ctx, f.h.issuer.Skid)
		}, func() {
			f.setStatus(pb.IssuerStatus_Destroyed)
		})
		require.NoError(t, err)
		assert.Equal(t, pb.IssuerStatus_Active, read.Status, "the lookup returns the issuer it read")
		assert.Equal(t, 0, f.registry.Len(), "the issuer built from the row is not kept")

		// a destroyed issuer answers nothing, from memory either
		_, _, err = f.registry.IssuerBySKID(f.ctx, f.h.issuer.Skid)
		assert.ErrorIs(t, err, ca.ErrIssuerNotActive)
	})

	t.Run("profile", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		var read, replaced *model.CertificateProfile
		var err error
		f.held.during(t, readFindProfile, peerProfile, func() {
			read, err = f.registry.FindProfile(f.ctx, f.org, noProject, peerProfile)
		}, func() {
			replaced = f.profile(f.org, noProject, peerProfileDef(peerProfile, issuerLabel, "48h"))
			f.registry.InvalidateProfile(f.org, noProject, peerProfile)
		})
		require.NoError(t, err)
		assert.Equal(t, f.h.peer.UpdatedAt.UnixMilli(), read.UpdatedAt.UnixMilli(), "the lookup returns the profile it read")

		p, err := f.registry.FindProfile(f.ctx, f.org, noProject, peerProfile)
		require.NoError(t, err)
		assert.Equal(t, replaced.UpdatedAt.UnixMilli(), p.UpdatedAt.UnixMilli(), "the profile is the replaced one")

		// the replaced profile is kept
		f.db.ResetCalls()
		_, err = f.registry.FindProfile(f.ctx, f.org, noProject, peerProfile)
		require.NoError(t, err)
		assert.Equal(t, 0, f.db.Calls(readFindProfile))
	})

	t.Run("purge", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		var err error
		f.held.during(t, readFindIssuer, issuerLabel, func() {
			_, err = f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: peerProfile})
		}, func() {
			f.registry.Purge()
		})
		require.NoError(t, err)
		assert.Equal(t, 0, f.registry.Len())
		f.db.ResetCalls()
		_, err = f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: peerProfile})
		require.NoError(t, err)
		assert.Equal(t, 1, f.db.Calls(readFindProfile), "nothing read before the purge is kept")
		assert.Equal(t, 1, f.db.Calls(readFindIssuer))
		assert.Equal(t, 1, f.registry.Len())
	})
}

// TestRegistry_InvalidateOtherOrg covers the lookups of an org while another
// org changes its issuers and profiles: they keep what they read
func TestRegistry_InvalidateOtherOrg(t *testing.T) {
	t.Parallel()
	noProject := xdb.ID(0)
	// otherOrg registers another org and returns what its changes invalidate
	otherOrg := func(f *heldFixture) func() {
		org := xdb.NewID(2)
		h := f.fixture.org(org)
		return func() {
			f.registry.InvalidateProfile(org, noProject, peerProfile)
			f.registry.InvalidateIssuer(h.issuer)
		}
	}

	t.Run("while the label is read", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		invalidate := otherOrg(f)
		req := &ca.ResolveRequest{OrgID: f.org, Profile: peerProfile}
		var first *ca.Resolution
		var err error
		f.held.during(t, readFindIssuer, issuerLabel, func() {
			first, err = f.registry.Resolve(f.ctx, req)
		}, invalidate)
		require.NoError(t, err)
		assert.Equal(t, 1, f.registry.Len())

		// the requests that follow, each after a change of the other org,
		// are served from memory
		for range burstSize {
			invalidate()
			res, err := f.registry.Resolve(f.ctx, req)
			require.NoError(t, err)
			require.Same(t, first.Issuer, res.Issuer)
		}
		assert.Equal(t, 1, f.held.count(readFindIssuer, issuerLabel))
		assert.Equal(t, 1, f.held.count(readFindProfile, peerProfile))
	})

	t.Run("while the issuer is built", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		invalidate := otherOrg(f)
		row := f.responder()
		release, wait := f.burst(row, burstSize)
		invalidate()
		close(release)
		issuers, errs := wait()
		for i := range issuers {
			require.NoError(t, errs[i])
			assert.Same(t, issuers[0], issuers[i])
		}
		assert.Equal(t, 1, f.builds())
		assert.Equal(t, 1, f.registry.Len(), "the issuer is kept")
	})

	t.Run("by key identifier, while the row is read", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		invalidate := otherOrg(f)
		skid := f.h.issuer.Skid
		var err error
		f.held.during(t, readGetIssuerBySKID, skid, func() {
			_, _, err = f.registry.IssuerBySKID(f.ctx, skid)
		}, invalidate)
		require.NoError(t, err)
		assert.Equal(t, 0, f.registry.Len(), "the lookup did not know the org of the row yet")

		_, _, err = f.registry.IssuerBySKID(f.ctx, skid)
		require.NoError(t, err)
		assert.Equal(t, 1, f.registry.Len())
	})

	t.Run("by key identifier, while the issuer is built", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		invalidate := otherOrg(f)
		row := f.responder()
		var err error
		f.held.during(t, readFindProfile, ocspProfile, func() {
			_, _, err = f.registry.IssuerBySKID(f.ctx, row.Skid)
		}, invalidate)
		require.NoError(t, err)
		assert.Equal(t, 1, f.registry.Len(), "the issuer is kept")
	})
}

// TestRegistry_Burst covers the requests that arrive while an issuer is
// built: they wait for the build and take its issuer, also when it is not
// kept, unless they began after an invalidation that the build did not see
func TestRegistry_Burst(t *testing.T) {
	t.Parallel()
	noProject := xdb.ID(0)

	t.Run("the org invalidates during the build", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		row := f.responder()
		release, wait := f.burst(row, burstSize)
		f.registry.InvalidateProfile(f.org, noProject, otherLabel)
		close(release)
		issuers, errs := wait()
		for i := range issuers {
			require.NoError(t, errs[i])
			assert.Same(t, issuers[0], issuers[i])
		}
		assert.Equal(t, 1, f.builds(), "one build serves the burst")
		assert.Equal(t, 0, f.registry.Len(), "the issuer is not kept")

		// nothing of the burst is left: the next request builds, and keeps
		issuer, err := f.resolve()
		require.NoError(t, err)
		assert.NotSame(t, issuers[0], issuer)
		assert.Equal(t, 2, f.builds())
		assert.Equal(t, 1, f.registry.Len())
	})

	t.Run("a request that begins after the invalidation", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		row := f.responder()
		release, wait := f.burst(row, 1)
		f.registry.InvalidateProfile(f.org, noProject, otherLabel)
		var late *authority.Issuer
		var lateErr error
		done := make(chan struct{})
		go func() {
			defer close(done)
			late, lateErr = f.resolve()
		}()
		require.Eventually(t, func() bool {
			return f.registry.Waiting(row.ID) == 1
		}, parkTimeout, time.Millisecond, "the request waits for the build")
		close(release)
		issuers, errs := wait()
		<-done
		require.NoError(t, errs[0])
		require.NoError(t, lateErr)
		assert.NotSame(t, issuers[0], late, "the build began before the invalidation")
		assert.Equal(t, 2, f.builds())

		// the issuer of the later request is the one in memory
		issuer, err := f.resolve()
		require.NoError(t, err)
		assert.Same(t, late, issuer)
		assert.Equal(t, 2, f.builds())
	})

	t.Run("a build that fails", func(t *testing.T) {
		t.Parallel()
		const requests = 4
		f := newHeldFixture(t)
		row := f.responder()
		inactive := ocspProfileDef(ocspProfile)
		inactive.Status = pb.ItemStatus_Inactive
		f.profile(f.org, noProject, inactive)
		release, wait := f.burst(row, requests)
		close(release)
		_, errs := wait()
		for _, err := range errs {
			assert.ErrorContains(t, err, "delegated OCSP profile")
		}
		assert.Equal(t, requests, f.builds(), "every request builds in its turn")
		assert.Equal(t, 0, f.registry.Len())
	})
}

// TestRegistry_RefreshNotKept covers a lookup that read a newer row than the
// one in memory, after a change of another instance, while its org
// invalidated something else: the newer row is not kept, and the older one
// does not stay in its place
func TestRegistry_RefreshNotKept(t *testing.T) {
	t.Parallel()
	noProject := xdb.ID(0)

	t.Run("profile", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		row := f.responder()
		_, err := f.registry.FindProfile(f.ctx, f.org, noProject, ocspProfile)
		require.NoError(t, err)
		def := ocspProfileDef(ocspProfile)
		def.Expiry = "24h"
		changed := f.profile(f.org, noProject, def)

		// the build of the issuer reads the profile of its responder again
		var issuer *authority.Issuer
		f.held.during(t, readFindProfile, ocspProfile, func() {
			issuer, err = f.registry.Issuer(f.ctx, row)
		}, func() {
			f.registry.InvalidateProfile(f.org, noProject, otherLabel)
		})
		require.NoError(t, err)
		assert.Equal(t, csr.Duration(24*time.Hour), issuer.Profile(ocspProfile).Expiry)
		p, err := f.registry.FindProfile(f.ctx, f.org, noProject, ocspProfile)
		require.NoError(t, err)
		assert.Equal(t, changed.UpdatedAt.UnixMilli(), p.UpdatedAt.UnixMilli(), "the profile the issuer was built with")
	})

	t.Run("issuer", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		row := f.responder()
		_, err := f.registry.Issuer(f.ctx, row)
		require.NoError(t, err)
		require.Equal(t, 1, f.registry.Len())
		changed, err := f.db.UpdateIssuer(f.ctx, &query.UpdateIssuerRequest{
			ID:    row.ID.UInt64(),
			OrgID: f.org.UInt64(),
		})
		require.NoError(t, err)

		f.held.during(t, readFindProfile, ocspProfile, func() {
			_, err = f.registry.Issuer(f.ctx, changed)
		}, func() {
			f.registry.InvalidateProfile(f.org, noProject, otherLabel)
		})
		require.NoError(t, err)
		assert.Equal(t, 0, f.registry.Len(), "the issuer of the older row left the memory")
		_, found, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
		require.NoError(t, err)
		assert.Equal(t, changed.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli())
		assert.Equal(t, 1, f.held.count(readGetIssuerBySKID, row.Skid))
	})
}

// TestRegistry_InvalidateRace runs lookups against the changes of one
// writer, as the operations of an org are serialized, while the invalidations
// of other requests keep the lookups reading the DB: whatever the lookups
// read and keep meanwhile, the writer finds what it stored once its
// invalidation returned
func TestRegistry_InvalidateRace(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	org := xdb.NewID(1)
	noProject := xdb.ID(0)
	h := f.org(org)
	cfg, err := json.Marshal(&pb.IssuerConfig{AllowedProfiles: []string{ocspProfile}})
	require.NoError(t, err)

	const (
		readers = 8
		// the writer makes up to rounds changes, for as long as budget: with
		// one or two CPUs and the race detector a round takes much longer
		rounds = 300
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
				switch i {
				case 0:
					_, err = f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: peerProfile})
				case 1:
					_, _, err = f.registry.IssuerBySKID(f.ctx, h.issuer.Skid)
				default:
					_, err = f.registry.FindIssuer(f.ctx, org, noProject, issuerLabel)
					if err == nil {
						_, err = f.registry.FindProfile(f.ctx, org, noProject, peerProfile)
					}
				}
				if !assert.NoError(t, err) {
					return
				}
			}
		})
	}
	wg.Go(func() {
		for !stopped() {
			f.registry.InvalidateIssuer(h.issuer)
			f.registry.InvalidateProfile(org, noProject, peerProfile)
			runtime.Gosched()
		}
	})
	defer func() {
		close(stop)
		wg.Wait()
	}()

	expiries := []string{"48h", "168h"}
	deadline := time.Now().Add(budget)
	for round := 0; round < rounds && time.Now().Before(deadline); round++ {
		issuer, err := f.db.UpdateIssuer(f.ctx, &query.UpdateIssuerRequest{
			ID:     h.issuer.ID.UInt64(),
			OrgID:  org.UInt64(),
			Config: cfg,
		})
		require.NoError(t, err)
		f.registry.InvalidateIssuer(issuer)
		row, err := f.registry.FindIssuer(f.ctx, org, noProject, issuerLabel)
		require.NoError(t, err)
		require.Equal(t, issuer.UpdatedAt.UnixMilli(), row.UpdatedAt.UnixMilli(), "round %d: the issuer of the label", round)
		_, row, err = f.registry.IssuerBySKID(f.ctx, issuer.Skid)
		require.NoError(t, err)
		require.Equal(t, issuer.UpdatedAt.UnixMilli(), row.UpdatedAt.UnixMilli(), "round %d: the issuer of the key identifier", round)

		profile := f.profile(org, noProject, peerProfileDef(peerProfile, issuerLabel, expiries[round%len(expiries)]))
		f.registry.InvalidateProfile(org, noProject, peerProfile)
		p, err := f.registry.FindProfile(f.ctx, org, noProject, peerProfile)
		require.NoError(t, err)
		require.Equal(t, profile.UpdatedAt.UnixMilli(), p.UpdatedAt.UnixMilli(), "round %d: the profile", round)
	}
}
