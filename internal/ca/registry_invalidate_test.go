package ca_test

import (
	"context"
	"crypto"
	"encoding/json"
	"runtime"
	"slices"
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
	readGetIssuer       = "GetIssuer"
	readGetIssuerBySKID = "GetIssuerBySKID"
	readListIssuers     = "ListIssuers"
	// the reads of the current CRLs that the fake DB counts: of a page of
	// issuers, and of one issuer
	readGetCrls = "GetCrls"
	readGetCrl  = "GetCrl"

	// responderLabel is the label of the issuer of heldFixture.responder,
	// and responderPeer the profile that signs with it
	responderLabel = "RESPONDER"
	responderPeer  = "responder-peer"
	// otherLabel is a label that nothing has: what is invalidated under it
	// is something else of its org
	otherLabel = "other"
	// burstSize is the number of lookups of a burst
	burstSize = 32
)

// heldDb is the fake DB that counts the reads of the registry by method and
// argument (the label, or the key identifier) and can make some of them wait
// once they have their rows, so that a test commits a change and invalidates
// it before the lookups do anything with what they read
type heldDb struct {
	*fakeDb
	heldReader
	// lists are the pages of issuers that were listed, in the order of the
	// reads; the lock of the reader guards them
	lists []listedPage
}

// listedPage is a read of a page of issuers: their status, and the ID of the
// issuer that the page begins after, zero for the first page
type listedPage struct {
	status pb.IssuerStatus_Enum
	after  uint64
}

// firstPage returns the read of the first page of the issuers of a status
func firstPage(status pb.IssuerStatus_Enum) listedPage {
	return listedPage{
		status: status,
	}
}

// pageAfter returns the read of the page of the issuers of a status that
// begins after the row
func pageAfter(status pb.IssuerStatus_Enum, row *model.Issuer) listedPage {
	return listedPage{
		status: status,
		after:  row.ID.UInt64(),
	}
}

// heldReader counts the reads of a fake store by method and argument and can
// make some of them wait once they have their rows. The zero value counts and
// holds nothing yet.
type heldReader struct {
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

// read counts the read and waits when it is one to hold. Every read yields,
// as a query does: other goroutines run between the read of a lookup and
// what the lookup does with the row, also on one CPU.
func (d *heldReader) read(method, arg string) {
	key := readKey(method, arg)
	d.mu.Lock()
	if d.reads == nil {
		d.reads = map[string]int{}
	}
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
	runtime.Gosched()
}

// count returns the number of reads of the method with the argument
func (d *heldReader) count(method, arg string) int {
	d.mu.Lock()
	defer d.mu.Unlock()
	return d.reads[readKey(method, arg)]
}

// hold makes the next n reads of the method with the argument wait
func (d *heldReader) hold(n int, method, arg string) *heldReads {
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

func (d *heldDb) GetIssuer(ctx context.Context, id uint64) (*model.Issuer, error) {
	m, err := d.fakeDb.GetIssuer(ctx, id)
	d.read(readGetIssuer, idArg(id))
	return m, err
}

func (d *heldDb) GetIssuerBySKID(ctx context.Context, skid string) (*model.Issuer, error) {
	m, err := d.fakeDb.GetIssuerBySKID(ctx, skid)
	d.read(readGetIssuerBySKID, skid)
	return m, err
}

// ListIssuers reads a page of the issuers of a status, which is the argument
// of the read, and records the page
func (d *heldDb) ListIssuers(ctx context.Context, req *query.ListIssuersRequest) (*model.IssuerResult, error) {
	res, err := d.fakeDb.ListIssuers(ctx, req)
	d.heldReader.mu.Lock()
	d.lists = append(d.lists, listedPage{
		status: req.Status,
		after:  req.Cursor.LastID(),
	})
	d.heldReader.mu.Unlock()
	d.read(readListIssuers, req.Status.String())
	return res, err
}

// listed returns the pages of issuers that were listed, in the order of the
// reads
func (d *heldDb) listed() []listedPage {
	d.heldReader.mu.Lock()
	defer d.heldReader.mu.Unlock()
	return slices.Clone(d.lists)
}

func (d *heldDb) FindProfile(ctx context.Context, orgID, projectID uint64, label string) (*model.CertificateProfile, error) {
	m, err := d.fakeDb.FindProfile(ctx, orgID, projectID, label)
	d.read(readFindProfile, label)
	return m, err
}

// during runs the lookup and, after its read of the method with the
// argument has the row and before the lookup goes on with it, the change:
// what another request commits and invalidates while the lookup is on its way
func (d *heldReader) during(t *testing.T, method, arg string, lookup, change func()) {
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
	held := &heldDb{fakeDb: f.db}
	registry := ca.NewRegistry(held, f.keys, ca.Options{})
	t.Cleanup(func() { _ = registry.Close() })
	return &heldFixture{
		fixture:  f,
		org:      org,
		h:        h,
		held:     held,
		registry: registry,
	}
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

// joined returns the channel that gets the number of the requests of a build
// of an issuer whenever a request joins one: the request that builds, and
// each one that waits for it
func (f *heldFixture) joined() <-chan int {
	// more than the requests of a test: the registry does not wait for it
	joined := make(chan int, 16*burstSize)
	f.registry.OnBuildJoined(func(_ uint64, requests int) {
		select {
		case joined <- requests:
		default:
		}
	})
	return joined
}

// awaitRequests waits until a build has n requests at once: all of them wait
// then, but the one that builds. None of them returns before, which returned
// would tell.
func awaitRequests[T any](t *testing.T, joined <-chan int, n int, returned <-chan T) {
	t.Helper()
	for {
		select {
		case requests := <-joined:
			if requests == n {
				return
			}
		case <-returned:
			require.FailNow(t, "a request returned without waiting for the build")
		}
	}
}

// requireHeld waits until the reads that are held all wait: a build is on its
// way then. No request returns before, which returned would tell.
func requireHeld[T any](t *testing.T, h *heldReads, returned <-chan T) {
	t.Helper()
	select {
	case <-h.all:
	case <-returned:
		require.FailNow(t, "a request returned and no build read", h.read)
	}
}

// resolve returns the issuer of responder for a request
func (f *heldFixture) resolve() (*authority.Issuer, error) {
	res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: responderPeer})
	if err != nil {
		return nil, err
	}
	return res.Issuer, nil
}

// TestRegistry_InvalidateDuringLookup covers a lookup that read a label
// from the DB before another request committed a change and invalidated it:
// what the lookup read is returned to its caller, and the resolution is not
// kept in memory, so the next lookup finds what the change stored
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
			_, err = f.registry.FindIssuer(f.ctx, f.org, noProject, issuerLabel)
		}, f.registry.Purge)
		require.NoError(t, err)
		f.held.during(t, readFindProfile, peerProfile, func() {
			_, err = f.registry.FindProfile(f.ctx, f.org, noProject, peerProfile)
		}, f.registry.Purge)
		require.NoError(t, err)

		// nothing read before the purge is kept; what is read after it is
		for range 2 {
			_, err = f.registry.FindIssuer(f.ctx, f.org, noProject, issuerLabel)
			require.NoError(t, err)
			_, err = f.registry.FindProfile(f.ctx, f.org, noProject, peerProfile)
			require.NoError(t, err)
		}
		assert.Equal(t, 2, f.held.count(readFindIssuer, issuerLabel))
		assert.Equal(t, 2, f.held.count(readFindProfile, peerProfile))
	})
}

// TestRegistry_InvalidateBeforeBuild covers the request that read the label
// of its issuer before a change of the issuer was stored and invalidated. It
// signs with the issuer it read, and that issuer may stay in memory under
// its ID. The requests after it do not get it: they read the label again,
// and the row of the change builds the issuer again or refuses the request.
func TestRegistry_InvalidateBeforeBuild(t *testing.T) {
	t.Parallel()
	settings, err := json.Marshal(&pb.IssuerConfig{
		AllowedProfiles: []string{ocspProfile},
		OcspExpiry:      "2h",
	})
	require.NoError(t, err)

	tests := []struct {
		name   string
		change query.UpdateIssuerRequest
		// err is of the requests after the change; nil when they sign
		err error
	}{
		{
			name:   "settings",
			change: query.UpdateIssuerRequest{Config: settings},
		},
		{
			name:   "archived",
			change: query.UpdateIssuerRequest{Status: pb.IssuerStatus_Archived},
			err:    ca.ErrIssuerNotActive,
		},
		{
			name:   "destroyed",
			change: query.UpdateIssuerRequest{Status: pb.IssuerStatus_Destroyed},
			err:    ca.ErrIssuerNotActive,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newHeldFixture(t)
			req := &ca.ResolveRequest{OrgID: f.org, Profile: peerProfile}
			var first *ca.Resolution
			var err error
			var changed *model.Issuer
			f.held.during(t, readFindIssuer, issuerLabel, func() {
				first, err = f.registry.Resolve(f.ctx, req)
			}, func() {
				change := tc.change
				change.ID = f.h.issuer.ID.UInt64()
				change.OrgID = f.org.UInt64()
				var cerr error
				changed, cerr = f.db.UpdateIssuer(f.ctx, &change)
				require.NoError(t, cerr)
				f.registry.InvalidateIssuer(changed)
			})
			require.NoError(t, err, "the request signs with the issuer it read")
			assert.Equal(t, f.h.issuer.UpdatedAt.UnixMilli(), first.Row.UpdatedAt.UnixMilli())

			res, err := f.registry.Resolve(f.ctx, req)
			if tc.err != nil {
				assert.ErrorIs(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, changed.UpdatedAt.UnixMilli(), res.Row.UpdatedAt.UnixMilli(), "the row of the change")
			assert.NotSame(t, first.Issuer, res.Issuer, "the issuer is built again")
			assert.Equal(t, 2*time.Hour, res.Issuer.OcspExpiry())
		})
	}
}

// TestRegistry_InvalidateOtherOrg covers the lookups of an org while another
// org changes its issuers and profiles: they keep what they read
func TestRegistry_InvalidateOtherOrg(t *testing.T) {
	t.Parallel()
	noProject := xdb.ID(0)
	f := newHeldFixture(t)
	otherOrg := xdb.NewID(2)
	other := f.fixture.org(otherOrg)
	invalidate := func() {
		f.registry.InvalidateProfile(otherOrg, noProject, peerProfile)
		f.registry.InvalidateIssuer(other.issuer)
	}

	var err error
	f.held.during(t, readFindProfile, peerProfile, func() {
		_, err = f.registry.FindProfile(f.ctx, f.org, noProject, peerProfile)
	}, invalidate)
	require.NoError(t, err)
	req := &ca.ResolveRequest{OrgID: f.org, Profile: peerProfile}
	var first *ca.Resolution
	f.held.during(t, readFindIssuer, issuerLabel, func() {
		first, err = f.registry.Resolve(f.ctx, req)
	}, invalidate)
	require.NoError(t, err)

	// the requests that follow, each after a change of the other org, are
	// served from memory
	for range burstSize {
		invalidate()
		res, err := f.registry.Resolve(f.ctx, req)
		require.NoError(t, err)
		require.Same(t, first.Issuer, res.Issuer)
	}
	assert.Equal(t, 1, f.held.count(readFindIssuer, issuerLabel))
	assert.Equal(t, 1, f.held.count(readFindProfile, peerProfile))
}

// TestRegistry_BurstBuildsOnce covers the requests for an issuer that is not
// in memory while its org invalidates the issuer and a profile during the
// build, or the registry is purged or closed: one build serves all the
// requests that wait for it, which asked before the invalidation ended. The
// issuer was built from what was read before it, so it is not kept, and the
// request that follows builds the issuer again.
func TestRegistry_BurstBuildsOnce(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		change func(f *heldFixture, row *model.Issuer)
		// closed is true when the change closes the registry
		closed bool
	}{
		{
			name: "invalidated",
			change: func(f *heldFixture, row *model.Issuer) {
				f.registry.InvalidateProfile(f.org, xdb.ID(0), otherLabel)
				f.registry.InvalidateIssuer(row)
			},
		},
		{
			name: "purged",
			change: func(f *heldFixture, _ *model.Issuer) {
				f.registry.Purge()
			},
		},
		{
			name: "closed",
			change: func(f *heldFixture, _ *model.Issuer) {
				assert.NoError(f.t, f.registry.Close())
			},
			closed: true,
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newHeldFixture(t)
			row := f.responder()
			joined := f.joined()
			build := f.held.hold(1, readFindProfile, ocspProfile)
			release := sync.OnceFunc(func() { close(build.release) })
			defer release()
			issuers := make([]*authority.Issuer, burstSize)
			errs := make([]error, burstSize)
			returned := make(chan int, burstSize)
			for i := range burstSize {
				go func() {
					issuers[i], errs[i] = f.resolve()
					returned <- i
				}()
			}
			// every request has taken its generation and waits for the
			// build, which waits for the profile of the responder
			awaitRequests(t, joined, burstSize, returned)
			requireHeld(t, build, returned)
			tc.change(f, row)
			release()
			for range burstSize {
				<-returned
			}
			for i := range issuers {
				require.NoError(t, errs[i])
				assert.Same(t, issuers[0], issuers[i])
			}
			assert.Equal(t, 1, f.builds(), "one build serves the requests that waited")
			assert.Zero(t, f.registry.Len(), "the issuer was built from what was read before the invalidation")
			assert.Zero(t, f.registry.Builds(), "the build is gone with its last request")

			again, err := f.resolve()
			if tc.closed {
				require.ErrorIs(t, err, ca.ErrRegistryClosed)
				return
			}
			require.NoError(t, err)
			assert.NotSame(t, issuers[0], again, "the next request builds the issuer again")
			assert.Equal(t, 2, f.builds())
			assert.Equal(t, 1, f.registry.Len(), "and that one is kept")
		})
	}
}

// TestRegistry_RefreshNotKept covers a lookup that read a newer profile than
// the one in memory, after a change of another instance, while its org
// invalidated something else: the newer profile is not kept, and the older
// one does not stay in its place
func TestRegistry_RefreshNotKept(t *testing.T) {
	t.Parallel()
	noProject := xdb.ID(0)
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
	assert.Equal(t, 3, f.held.count(readFindProfile, ocspProfile), "it was read again")
}

// TestRegistry_InvalidateRace runs lookups against the changes of one
// writer, as the operations of an org are serialized, while the invalidations
// of other requests keep the lookups reading the DB: whatever the lookups
// read and keep meanwhile, the writer finds what it stored once its
// invalidation returned
func TestRegistry_InvalidateRace(t *testing.T) {
	t.Parallel()
	f := newHeldFixture(t)
	org, h := f.org, f.h
	noProject := xdb.ID(0)
	cfg, err := json.Marshal(&pb.IssuerConfig{AllowedProfiles: []string{ocspProfile}})
	require.NoError(t, err)
	_, keyHash := ocspHashes(t, h.issuer)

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
		res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: peerProfile})
		require.NoError(t, err)
		require.Equal(t, issuer.UpdatedAt.UnixMilli(), res.Row.UpdatedAt.UnixMilli(), "round %d: the issuer of a request", round)
		_, found, err := f.registry.IssuerBySKID(f.ctx, h.issuer.Skid)
		require.NoError(t, err)
		require.Equal(t, issuer.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli(), "round %d: the issuer of the key identifier", round)
		// a hash finds the issuer only while it is in memory, which the
		// invalidations of the other requests end at any moment
		_, found, err = f.registry.IssuerByKeyHash(f.ctx, crypto.SHA256, keyHash)
		if err == nil {
			require.Equal(t, issuer.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli(), "round %d: the issuer of the key hash", round)
		} else {
			require.ErrorIs(t, err, ca.ErrIssuerNotFound)
		}

		profile := f.profile(org, noProject, peerProfileDef(peerProfile, issuerLabel, expiries[round%len(expiries)]))
		f.registry.InvalidateProfile(org, noProject, peerProfile)
		p, err := f.registry.FindProfile(f.ctx, org, noProject, peerProfile)
		require.NoError(t, err)
		require.Equal(t, profile.UpdatedAt.UnixMilli(), p.UpdatedAt.UnixMilli(), "round %d: the profile", round)
	}
}
