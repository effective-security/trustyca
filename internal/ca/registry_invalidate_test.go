package ca_test

import (
	"context"
	"encoding/json"
	"runtime"
	"sync"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The reads of the registry that heldDb can hold
const (
	readFindIssuer      = "FindIssuer"
	readFindProfile     = "FindProfile"
	readGetIssuerBySKID = "GetIssuerBySKID"
)

// heldDb is the fake DB with one read that waits once it has its row, so
// that a test commits a change and invalidates it before the lookup does
// anything with what it read
type heldDb struct {
	*fakeDb

	mu sync.Mutex
	// method is the read that waits, once
	method string
	// read is closed when the read has its row, which it returns after
	// release is closed
	read    chan struct{}
	release chan struct{}
}

// hold waits when the method is the one to hold
func (d *heldDb) hold(method string) {
	d.mu.Lock()
	held := d.method == method
	if held {
		d.method = ""
	}
	read, release := d.read, d.release
	d.mu.Unlock()
	if held {
		close(read)
		<-release
	}
}

func (d *heldDb) FindIssuer(ctx context.Context, orgID, projectID uint64, label string) (*model.Issuer, error) {
	m, err := d.fakeDb.FindIssuer(ctx, orgID, projectID, label)
	d.hold(readFindIssuer)
	return m, err
}

func (d *heldDb) GetIssuerBySKID(ctx context.Context, skid string) (*model.Issuer, error) {
	m, err := d.fakeDb.GetIssuerBySKID(ctx, skid)
	d.hold(readGetIssuerBySKID)
	return m, err
}

func (d *heldDb) FindProfile(ctx context.Context, orgID, projectID uint64, label string) (*model.CertificateProfile, error) {
	m, err := d.fakeDb.FindProfile(ctx, orgID, projectID, label)
	d.hold(readFindProfile)
	return m, err
}

// during runs the lookup and, after its read of the method has the row and
// before the lookup goes on with it, the change: what another request
// commits and invalidates while the lookup is on its way
func (d *heldDb) during(t *testing.T, method string, lookup, change func()) {
	t.Helper()
	read, release, done := make(chan struct{}), make(chan struct{}), make(chan struct{})
	d.mu.Lock()
	d.method, d.read, d.release = method, read, release
	d.mu.Unlock()
	go func() {
		defer close(done)
		lookup()
	}()
	select {
	case <-read:
	case <-done:
		require.FailNow(t, "the lookup did not read", method)
	}
	func() {
		// also when the change fails the test
		defer close(release)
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
		f.held.during(t, readFindIssuer, func() {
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
		f.held.during(t, readFindIssuer, func() {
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
		f.held.during(t, readGetIssuerBySKID, func() {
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
		f.held.during(t, readFindProfile, func() {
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
		f.held.during(t, readFindIssuer, func() {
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
		rounds  = 300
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
	for round := range rounds {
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
