package ca_test

import (
	"sync"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// archivedElsewhere archives the issuer as another instance does: the row is
// stored with a later time of its update, and nothing is invalidated here
func (f *fixture) archivedElsewhere(row *model.Issuer) *model.Issuer {
	f.t.Helper()
	res, err := f.db.UpdateIssuer(f.ctx, &query.UpdateIssuerRequest{
		ID:     row.ID.UInt64(),
		OrgID:  row.OrgID.UInt64(),
		Status: pb.IssuerStatus_Archived,
	})
	require.NoError(f.t, err)
	require.True(f.t, res.UpdatedAt.UTC().After(row.UpdatedAt.UTC()), "a later version of the row")
	return res
}

// publishAll runs the CRL publisher of the instance over the issuers of the
// org: it lists the rows as the DB has them and builds their issuers
func (f *heldFixture) publishAll(t *testing.T) {
	t.Helper()
	res, err := ca.NewCrlPublisher(f.held, f.registry).PublishCrls(f.ctx, &ca.PublishCrlsRequest{
		OrgID: f.org,
		Force: true,
	})
	require.NoError(t, err)
	require.Zero(t, res.Failed)
}

// deleteResponderProfile deletes the profile of the responder of
// heldFixture.responder, as another instance does: an issuer that names it
// is not built any more
func (f *heldFixture) deleteResponderProfile(t *testing.T) {
	t.Helper()
	profile, err := f.db.FindProfile(f.ctx, f.org.UInt64(), 0, ocspProfile)
	require.NoError(t, err)
	_, err = f.db.DeleteProfile(f.ctx, f.org.UInt64(), profile.ID.UInt64())
	require.NoError(t, err)
}

// TestRegistry_LabelChangedElsewhere covers a sign request by a label whose
// resolution in memory is older than a change of another instance, which
// nothing invalidates here, when the registry has learned of the change from
// elsewhere: the CRL publisher of this instance listed the issuer with its
// later row, Archived, and built it from that row; or the issuer has left
// memory and is not built from the row of the resolution any more. The
// request is not answered from that resolution: the label is read from the
// DB, once, and the request gets what the DB names. A request that memory
// serves reads nothing, and one that names the issuer by its ID keeps the
// answer of that issuer.
func TestRegistry_LabelChangedElsewhere(t *testing.T) {
	t.Parallel()
	noProject := xdb.ID(0)
	// resolve signs with the issuer of the label of the peer profile
	resolve := func(f *heldFixture) (*ca.Resolution, error) {
		return f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: peerProfile})
	}
	// served has the label and the issuer in the memory of the instance
	served := func(t *testing.T) *heldFixture {
		t.Helper()
		f := newHeldFixture(t)
		res, err := resolve(f)
		require.NoError(t, err)
		require.Equal(t, f.h.issuer.ID.UInt64(), res.Row.ID.UInt64())
		require.Equal(t, 1, f.held.count(readFindIssuer, issuerLabel))
		return f
	}
	// requireArchived checks that memory has the issuer with its Archived
	// row, with no read of the DB
	requireArchived := func(t *testing.T, f *heldFixture) {
		t.Helper()
		_, found, err := f.registry.IssuerBySKID(f.ctx, f.h.issuer.Skid)
		require.NoError(t, err)
		require.Equal(t, pb.IssuerStatus_Archived, found.Status)
		require.Zero(t, f.held.count(readGetIssuerBySKID, f.h.issuer.Skid))
	}

	t.Run("renewed", func(t *testing.T) {
		t.Parallel()
		f := served(t)
		// another instance archives the issuer and activates its renewal
		// under the same label
		f.archivedElsewhere(f.h.issuer)
		next := f.root(f.org, noProject, issuerLabel, nil)
		f.publishAll(t)
		requireArchived(t, f)

		f.db.ResetCalls()
		res, err := resolve(f)
		require.NoError(t, err, "the label is read again: the DB has an Active issuer under it")
		assert.Equal(t, next.ID.UInt64(), res.Row.ID.UInt64())
		assert.Equal(t, next.Skid, res.Issuer.SubjectKID(), "the renewal signs")
		assert.Equal(t, 1, f.db.Calls(readFindIssuer), "one read of the label")
		assert.Zero(t, f.db.Calls(readGetIssuer))

		// and from memory then, as before
		f.db.ResetCalls()
		res, err = resolve(f)
		require.NoError(t, err)
		assert.Equal(t, next.ID.UInt64(), res.Row.ID.UInt64())
		assert.Zero(t, f.db.Calls(readFindIssuer), "a request that memory serves reads nothing")
		assert.Zero(t, f.db.Calls(readGetIssuer))

		// a request that names the archived issuer by its ID is refused
		// by that issuer: its label is not looked up
		_, err = f.registry.Resolve(f.ctx, &ca.ResolveRequest{
			OrgID:   f.org,
			Profile: peerProfile,
			Issuer:  f.h.issuer,
		})
		assert.ErrorIs(t, err, ca.ErrIssuerNotActive)
		assert.Zero(t, f.db.Calls(readFindIssuer))
		assert.Zero(t, f.db.Calls(readGetIssuer))
	})

	t.Run("renewed, a burst of requests", func(t *testing.T) {
		t.Parallel()
		f := served(t)
		f.archivedElsewhere(f.h.issuer)
		next := f.root(f.org, noProject, issuerLabel, nil)
		f.publishAll(t)
		requireArchived(t, f)

		f.db.ResetCalls()
		var wg sync.WaitGroup
		for range burstSize {
			wg.Go(func() {
				res, err := resolve(f)
				if assert.NoError(t, err) {
					assert.Equal(t, next.ID.UInt64(), res.Row.ID.UInt64())
				}
			})
		}
		wg.Wait()
		reads := f.db.Calls(readFindIssuer)
		assert.GreaterOrEqual(t, reads, 1)
		assert.LessOrEqual(t, reads, burstSize, "a request reads the label once at most")

		f.db.ResetCalls()
		_, err := resolve(f)
		require.NoError(t, err)
		assert.Zero(t, f.db.Calls(readFindIssuer))
	})

	t.Run("archived and not renewed", func(t *testing.T) {
		t.Parallel()
		f := served(t)
		f.archivedElsewhere(f.h.issuer)
		f.publishAll(t)
		requireArchived(t, f)

		// the DB names the Archived issuer: the refusal is the one of the
		// row that the DB has
		for reads := 1; reads <= 2; reads++ {
			f.db.ResetCalls()
			_, err := resolve(f)
			require.ErrorIs(t, err, ca.ErrIssuerNotActive)
			assert.Equal(t, 1, f.db.Calls(readFindIssuer), "the label is read once: it is not in memory any more")
			assert.Zero(t, f.db.Calls(readGetIssuer))
		}
		row, err := f.registry.FindIssuer(f.ctx, f.org, noProject, issuerLabel)
		require.NoError(t, err)
		assert.Equal(t, pb.IssuerStatus_Archived, row.Status, "the resolution that memory had is dropped")
	})

	t.Run("archived and deleted", func(t *testing.T) {
		t.Parallel()
		f := served(t)
		f.archivedElsewhere(f.h.issuer)
		f.publishAll(t)
		requireArchived(t, f)
		f.db.deleteIssuer(f.h.issuer.ID)

		f.db.ResetCalls()
		_, err := resolve(f)
		require.ErrorIs(t, err, ca.ErrIssuerNotFound, "the label names nothing any more")
		assert.Equal(t, 1, f.db.Calls(readFindIssuer))
	})

	// the issuer of the resolution left memory, and is not built from the
	// row of the resolution: another instance deleted the profile of its
	// responder
	t.Run("not built and renewed", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		advance := f.registry.ClockIssuers(heldTTL)
		row := f.responder()
		_, err := f.resolve()
		require.NoError(t, err)
		require.Equal(t, 1, f.builds())

		f.archivedElsewhere(row)
		next := f.root(f.org, noProject, responderLabel, nil)
		f.deleteResponderProfile(t)
		// the issuer expires, and the resolution of its label does not
		advance(heldTTL + time.Second)

		f.db.ResetCalls()
		res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: responderPeer})
		require.NoError(t, err, "the label is read again: the DB has an Active issuer under it")
		assert.Equal(t, next.ID.UInt64(), res.Row.ID.UInt64())
		assert.Equal(t, 2, f.builds(), "the build from the row of the resolution, which failed")
		assert.Equal(t, 1, f.db.Calls(readFindIssuer), "one read of the label")

		f.db.ResetCalls()
		_, err = f.resolve()
		require.NoError(t, err)
		assert.Zero(t, f.db.Calls(readFindIssuer))
	})

	t.Run("not built, and the label names the same row", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		advance := f.registry.ClockIssuers(heldTTL)
		f.responder()
		_, err := f.resolve()
		require.NoError(t, err)
		require.Equal(t, 1, f.builds())

		f.deleteResponderProfile(t)
		advance(heldTTL + time.Second)

		// the DB names the row that memory had: the failure of its build
		// is the answer, and it is not built a second time, by this request
		// or by the next one
		for range 2 {
			f.db.ResetCalls()
			_, err = f.resolve()
			require.ErrorContains(t, err, "is not found")
			assert.Equal(t, 2, f.builds(), "one build, which failed")
			assert.Equal(t, 1, f.db.Calls(readFindIssuer), "one read of the label")
		}
	})
}

// TestRegistry_LabelRenewedRace runs sign requests by a label and the pages
// of the CRL publisher of an instance while another instance renews the
// issuer of the label again and again, with nothing invalidated here: for
// the race detector, over the resolution that is dropped and read again. A
// request signs, or is refused while the label has no Active issuer between
// the two steps of a renewal. Once the publisher has listed the issuers after
// the last renewal, the label signs with that one.
func TestRegistry_LabelRenewedRace(t *testing.T) {
	t.Parallel()
	f := newHeldFixture(t)
	const (
		readers  = 8
		renewals = 12
	)
	resolve := func() (*ca.Resolution, error) {
		return f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: f.org, Profile: peerProfile})
	}
	_, err := resolve()
	require.NoError(t, err)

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
	for range readers {
		wg.Go(func() {
			for !stopped() {
				_, err := resolve()
				if err != nil && !assert.ErrorIs(t, err, ca.ErrIssuerNotActive) {
					return
				}
			}
		})
	}
	pub := ca.NewCrlPublisher(f.held, f.registry)
	wg.Go(func() {
		for !stopped() {
			res, err := pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{
				OrgID: f.org,
				Force: true,
			})
			if !assert.NoError(t, err) || !assert.Zero(t, res.Failed) {
				return
			}
		}
	})
	last := f.h.issuer
	for range renewals {
		f.archivedElsewhere(last)
		last = f.root(f.org, xdb.ID(0), issuerLabel, nil)
	}
	close(stop)
	wg.Wait()

	f.publishAll(t)
	res, err := resolve()
	require.NoError(t, err)
	assert.Equal(t, last.ID.UInt64(), res.Row.ID.UInt64(), "the last renewal signs")
	f.db.ResetCalls()
	_, err = resolve()
	require.NoError(t, err)
	assert.Zero(t, f.db.Calls(readFindIssuer), "from memory")
	assert.Zero(t, f.registry.Builds())
}
