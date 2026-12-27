package ca_test

import (
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// heldTTL is the TTL of the issuers of a registry whose clock a test moves
const heldTTL = time.Minute

// callerLookup is a lookup with the row that the caller of the registry read
type callerLookup struct {
	name string
	// signs is true when the lookup is of a sign request, which only an
	// Active issuer answers
	signs bool
	// publishes is true when the lookup publishes the CRL of the issuer
	publishes bool
	lookup    func(f *heldFixture, row *model.Issuer) error
}

// callerLookups returns the lookups with a row of the issuer of
// heldFixture.responder: the two of the registry, and the publication of a
// CRL, which signs with the issuer that the registry returns
func callerLookups() []callerLookup {
	return []callerLookup{
		{
			name: "Issuer",
			lookup: func(f *heldFixture, row *model.Issuer) error {
				_, err := f.registry.Issuer(f.ctx, row)
				return err
			},
		},
		{
			name:  "Resolve with the row",
			signs: true,
			lookup: func(f *heldFixture, row *model.Issuer) error {
				_, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{
					OrgID:   f.org,
					Profile: responderPeer,
					Issuer:  row,
				})
				return err
			},
		},
		{
			name:      "PublishCrl",
			publishes: true,
			lookup: func(f *heldFixture, row *model.Issuer) error {
				_, _, err := ca.NewCrlPublisher(f.held, f.registry).PublishCrl(f.ctx, row, true)
				return err
			},
		},
	}
}

// requireNotLoaded checks that the registry built no issuer of the row and
// has none: the lookups of an OCSP request do not find one, and no CRL of it
// is stored
func (f *heldFixture) requireNotLoaded(t *testing.T, row *model.Issuer) {
	t.Helper()
	assert.Zero(t, f.builds(), "the issuer is not built")
	assert.Zero(t, f.registry.Len(), "no issuer is in memory")
	for _, h := range f.byHashes(t, row) {
		_, _, err := h.lookup()
		assert.ErrorIs(t, err, ca.ErrIssuerNotFound, h.name)
	}
	_, err := f.db.GetCrl(f.ctx, row.Skid)
	assert.True(t, xdb.IsNotFoundError(err), "no CRL is stored: %v", err)
}

// TestRegistry_CallerRow_Status covers the status of the issuer of a row
// that the caller of the registry read (Issuer and the publication of a CRL,
// and Resolve for a request that names its issuer by ID) when the issuer got
// another status after the caller read it, and the change was invalidated:
// the registry reads the row itself, and builds no issuer from a row whose
// status does not allow the use of the lookup. An issuer that was destroyed
// keeps the reference of its key, and the key may still be in its provider,
// as it is here: it is not loaded, signs no CRL and is not found by an OCSP
// request afterwards.
func TestRegistry_CallerRow_Status(t *testing.T) {
	t.Parallel()
	// the statuses that the caller read the row with, and the ones that the
	// issuer got afterwards
	reads := []pb.IssuerStatus_Enum{
		pb.IssuerStatus_Active,
		pb.IssuerStatus_Archived,
	}
	changes := []pb.IssuerStatus_Enum{
		pb.IssuerStatus_Archived,
		pb.IssuerStatus_Destroyed,
		pb.IssuerStatus_Pending,
		pb.IssuerStatus_External,
	}
	for _, l := range callerLookups() {
		for _, read := range reads {
			if l.signs && read != pb.IssuerStatus_Active {
				continue
			}
			for _, change := range changes {
				if change == read {
					continue
				}
				// an Archived issuer still publishes its CRL
				loads := change == pb.IssuerStatus_Archived && !l.signs
				t.Run(l.name+", "+read.String()+" to "+change.String(), func(t *testing.T) {
					t.Parallel()
					f := newHeldFixture(t)
					row := f.responder()
					if read != pb.IssuerStatus_Active {
						row = f.changeStatus(row, read)
					}
					changed := f.changeStatus(row, change)

					err := l.lookup(f, row)
					if loads {
						require.NoError(t, err)
						assert.Equal(t, 1, f.builds())
						_, found, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
						require.NoError(t, err)
						assert.Equal(t, changed.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli(), "the row of the change")
						return
					}
					require.ErrorIs(t, err, ca.ErrIssuerNotActive)
					f.requireNotLoaded(t, row)
					_, _, err = f.registry.IssuerBySKID(f.ctx, row.Skid)
					if change == pb.IssuerStatus_Archived {
						// it does not sign, and it answers for its
						// certificates
						require.NoError(t, err)
						assert.Equal(t, 1, f.builds())
						return
					}
					assert.ErrorIs(t, err, ca.ErrIssuerNotActive)
					f.requireNotLoaded(t, row)

					// the caller reads the row again: nothing is read for a
					// row that says so itself
					before := f.held.count(readGetIssuer, idArg(row.ID.UInt64()))
					assert.ErrorIs(t, l.lookup(f, changed), ca.ErrIssuerNotActive)
					assert.Equal(t, before, f.held.count(readGetIssuer, idArg(row.ID.UInt64())))
					f.requireNotLoaded(t, row)
				})
			}
		}
	}

	// the issuer is destroyed while the registry has read its row: the
	// lookup ran beside the destruction and answers with what it read, and
	// nothing of it is in memory afterwards
	for _, l := range callerLookups() {
		if l.publishes {
			// the publication reads more than the row, in an order of its
			// own: the lookup of the registry is the one that is held
			continue
		}
		t.Run(l.name+", destroyed beside the read", func(t *testing.T) {
			t.Parallel()
			f := newHeldFixture(t)
			row := f.responder()
			var err error
			f.held.during(t, readGetIssuer, idArg(row.ID.UInt64()), func() {
				err = l.lookup(f, row)
			}, func() {
				f.changeStatus(row, pb.IssuerStatus_Destroyed)
			})
			require.NoError(t, err, "the lookup ran beside the destruction")
			assert.Equal(t, 1, f.builds())
			assert.Zero(t, f.registry.Len(), "the issuer is not kept")
			for _, h := range f.byHashes(t, row) {
				_, _, err := h.lookup()
				assert.ErrorIs(t, err, ca.ErrIssuerNotFound, h.name)
			}
			_, _, err = f.registry.IssuerBySKID(f.ctx, row.Skid)
			assert.ErrorIs(t, err, ca.ErrIssuerNotActive)
			assert.ErrorIs(t, l.lookup(f, row), ca.ErrIssuerNotActive)
			assert.Equal(t, 1, f.builds(), "the destroyed issuer is not built")
		})
	}
}

// TestRegistry_ExpiredBesideBuild covers an issuer in memory that expires
// while a request of the issuer still waits for its build, which is what
// keeps the build of an issuer alive from one request to the next under
// load. The issuer that the build kept is in memory, and nowhere else: once
// it has expired, the next request builds it again, with what the DB has
// then, as it does when no request waits. Another instance changed the
// profile of the responder meanwhile, which raises no generation here and
// does not change the row of the issuer: only the TTL shows it.
func TestRegistry_ExpiredBesideBuild(t *testing.T) {
	t.Parallel()
	lookups := []struct {
		name   string
		lookup func(f *heldFixture, row *model.Issuer) (*authority.Issuer, error)
	}{
		{
			name: "Resolve by a label",
			lookup: func(f *heldFixture, _ *model.Issuer) (*authority.Issuer, error) {
				return f.resolve()
			},
		},
		{
			name: "Resolve with the row",
			lookup: func(f *heldFixture, row *model.Issuer) (*authority.Issuer, error) {
				res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{
					OrgID:   f.org,
					Profile: responderPeer,
					Issuer:  row,
				})
				if err != nil {
					return nil, err
				}
				return res.Issuer, nil
			},
		},
		{
			name: "Issuer",
			lookup: func(f *heldFixture, row *model.Issuer) (*authority.Issuer, error) {
				return f.registry.Issuer(f.ctx, row)
			},
		},
		{
			name: "IssuerBySKID",
			lookup: func(f *heldFixture, row *model.Issuer) (*authority.Issuer, error) {
				issuer, _, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
				return issuer, err
			},
		},
	}
	for _, tc := range lookups {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newHeldFixture(t)
			advance := f.registry.ClockIssuers(heldTTL)
			row := f.responder()
			// a request of the issuer waits for its build the whole time
			leave := f.registry.JoinBuild(row.ID.UInt64())
			left := false
			defer func() {
				if !left {
					leave()
				}
			}()

			first, err := tc.lookup(f, row)
			require.NoError(t, err)
			require.Equal(t, 1, f.builds())
			require.Equal(t, 1, f.registry.Len(), "the issuer is kept")
			advance(heldTTL)
			again, err := tc.lookup(f, row)
			require.NoError(t, err)
			assert.Same(t, first, again, "memory serves until the TTL has passed")
			require.Equal(t, 1, f.builds())

			// another instance replaces the profile of the responder
			def := ocspProfileDef(ocspProfile)
			def.Expiry = "24h"
			f.profile(f.org, xdb.ID(0), def)
			advance(time.Second)
			second, err := tc.lookup(f, row)
			require.NoError(t, err)
			assert.NotSame(t, first, second, "the issuer that expired is not served")
			assert.Equal(t, 2, f.builds(), "it is built again")
			assert.Equal(t, 24*time.Hour, second.Profiles()[ocspProfile].Expiry.TimeDuration(), "with the profile that the DB has")
			again, err = tc.lookup(f, row)
			require.NoError(t, err)
			assert.Same(t, second, again, "and kept")
			assert.Equal(t, 2, f.builds())

			leave()
			left = true
			assert.Zero(t, f.registry.Builds())
		})
	}
}

// TestRegistry_BuildHolds covers what the build of an issuer holds for the
// requests that wait for it: the issuer that it did not keep, since no other
// place has it, and nothing once a build is kept, since memory has that one
func TestRegistry_BuildHolds(t *testing.T) {
	t.Parallel()
	f := newHeldFixture(t)
	row := f.responder()
	id := row.ID.UInt64()
	// a request of the issuer waits for its build the whole time
	leave := f.registry.JoinBuild(id)
	left := false
	defer func() {
		if !left {
			leave()
		}
	}()
	require.False(t, f.registry.BuildHolds(id))

	var err error
	f.held.during(t, readFindProfile, ocspProfile, func() {
		_, err = f.registry.Issuer(f.ctx, row)
	}, func() {
		f.registry.InvalidateIssuer(row)
	})
	require.NoError(t, err)
	require.Zero(t, f.registry.Len(), "the issuer is not kept")
	assert.True(t, f.registry.BuildHolds(id), "the build holds it for the requests that wait")

	_, err = f.registry.Issuer(f.ctx, row)
	require.NoError(t, err)
	require.Equal(t, 1, f.registry.Len(), "the next one is kept")
	assert.False(t, f.registry.BuildHolds(id), "memory has it, and the build holds none")

	leave()
	left = true
	assert.Zero(t, f.registry.Builds())
	assert.False(t, f.registry.BuildHolds(id))
}

// TestCrlPublisher_PublishCrls_Rows covers the issuers of a page of the
// publisher with a cold registry: they are built from the rows of the page,
// with no read of each row, and kept.
func TestCrlPublisher_PublishCrls_Rows(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	const orgs = 3
	want := 0
	for org := uint64(1); org <= orgs; org++ {
		h := f.org(xdb.NewID(org))
		f.db.setIssuerStatus(h.root.ID, pb.IssuerStatus_Archived)
		want += 2
	}
	// the registry of the fixture built the issuers that signed the others
	f.registry.Purge()
	require.Zero(t, f.registry.Len())
	pub := ca.NewCrlPublisher(f.db, f.registry)

	f.db.ResetCalls()
	res, err := pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{AllOrgs: true})
	require.NoError(t, err)
	assert.Len(t, res.Crls, want)
	assert.Zero(t, res.Failed)
	assert.Equal(t, 2, f.db.Calls(readListIssuers), "a page of Active and a page of Archived issuers")
	assert.Zero(t, f.db.Calls(readGetIssuer), "no read of an issuer of a page")
	assert.Zero(t, f.db.Calls(readGetIssuerBySKID))
	assert.Equal(t, want, f.registry.Len(), "the issuers are kept")

	// and from memory then
	f.db.ResetCalls()
	res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{AllOrgs: true, Force: true})
	require.NoError(t, err)
	assert.Len(t, res.Crls, want)
	assert.Equal(t, 2, f.db.Calls(readListIssuers))
	assert.Zero(t, f.db.Calls(readGetIssuer))
	assert.Equal(t, want, f.registry.Len())
}

// TestCrlPublisher_PublishCrls_Invalidated covers a page of the publisher
// that was listed before a change of one of its issuers, which is
// invalidated before the publisher builds the issuer. The row of the page may
// be older than the change then, as the row of any caller: the registry reads
// the rows of that org again, and no issuer is built from the row of the
// page. The CRL is signed by the issuer of the change, which is kept, and an
// issuer that was destroyed is skipped: no CRL of it is signed.
func TestCrlPublisher_PublishCrls_Invalidated(t *testing.T) {
	t.Parallel()
	changes := []struct {
		name   string
		status pb.IssuerStatus_Enum
		// skipped is true when the issuer publishes no CRL after the change
		skipped bool
	}{
		{
			name: "the settings",
		},
		{
			name:   "archived",
			status: pb.IssuerStatus_Archived,
		},
		{
			name:    "destroyed",
			status:  pb.IssuerStatus_Destroyed,
			skipped: true,
		},
	}
	for _, tc := range changes {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newHeldFixture(t)
			row, root := f.h.issuer, f.h.root
			reads := func(m *model.Issuer) int {
				return f.held.count(readGetIssuer, idArg(m.ID.UInt64()))
			}
			pub := ca.NewCrlPublisher(f.held, f.registry)
			var res *ca.PublishCrlsResult
			var err error
			var changed *model.Issuer
			f.held.during(t, readListIssuers, pb.IssuerStatus_Active.String(), func() {
				res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: f.org})
			}, func() {
				if tc.status == pb.IssuerStatus_Unknown {
					changed = f.changeSettings(row)
				} else {
					changed = f.changeStatus(row, tc.status)
				}
			})
			require.NoError(t, err)
			assert.Zero(t, res.Failed)
			assert.Equal(t, 1, reads(row), "the row of the page is read again: its org invalidated since")
			assert.Equal(t, 1, reads(root))
			if tc.skipped {
				assert.Len(t, res.Crls, 1, "the root")
				assert.Equal(t, 1, res.Skipped)
				_, err = f.db.GetCrl(f.ctx, row.Skid)
				assert.True(t, xdb.IsNotFoundError(err), "no CRL is stored: %v", err)
				assert.Equal(t, 1, f.registry.Len(), "the root")
				for _, h := range f.byHashes(t, row) {
					_, _, err := h.lookup()
					assert.ErrorIs(t, err, ca.ErrIssuerNotFound, h.name)
				}
				_, _, err = f.registry.IssuerBySKID(f.ctx, row.Skid)
				assert.ErrorIs(t, err, ca.ErrIssuerNotActive)
				return
			}
			assert.Len(t, res.Crls, 2, "the root and the issuer")
			assert.Equal(t, 2, f.registry.Len(), "the issuers of the rows that were read again are kept")
			issuer, found, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
			require.NoError(t, err)
			assert.Equal(t, changed.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli(), "the row of the change")
			if tc.status == pb.IssuerStatus_Unknown {
				assert.Equal(t, changedOcspExpiry, issuer.OcspExpiry(), "the settings of the change")
			}

			// the next page is listed after the change: nothing is read
			// again
			res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: f.org, Force: true})
			require.NoError(t, err)
			assert.Len(t, res.Crls, 2)
			assert.Equal(t, 2, f.registry.Len())
			assert.Equal(t, 1, reads(row))
			assert.Equal(t, 1, reads(root))
		})
	}
}

// TestCrlPublisher_PublishCrls_InvalidatedBesideBuild covers a page of the
// publisher when an issuer of its org is invalidated while the publisher
// builds an issuer from the row of the page, under the generation that was
// taken before the page was listed: the CRL is signed, by a run that built
// beside the change, and the issuer is not kept. The other issuers of the
// org, which the page lists after it, are read again.
func TestCrlPublisher_PublishCrls_InvalidatedBesideBuild(t *testing.T) {
	t.Parallel()
	f := newHeldFixture(t)
	// the newest issuer of the org: the first of its page
	row := f.responder()
	reads := func(m *model.Issuer) int {
		return f.held.count(readGetIssuer, idArg(m.ID.UInt64()))
	}
	pub := ca.NewCrlPublisher(f.held, f.registry)
	var res *ca.PublishCrlsResult
	var err error
	var changed *model.Issuer
	// the build of the issuer reads the profile of its responder
	f.held.during(t, readFindProfile, ocspProfile, func() {
		res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: f.org})
	}, func() {
		changed = f.changeSettings(row)
	})
	require.NoError(t, err)
	assert.Zero(t, res.Failed)
	if assert.Len(t, res.Crls, 3) {
		assert.Equal(t, row.Skid, res.Crls[0].Ikid, "the issuer that was built beside the change")
	}
	assert.Zero(t, reads(row), "the generation was the one of the page when the build began")
	assert.Equal(t, 1, f.builds())
	assert.Equal(t, 1, reads(f.h.issuer), "the rows that follow are read again")
	assert.Equal(t, 1, reads(f.h.root))
	assert.Equal(t, 2, f.registry.Len(), "the issuer of the row of the page is not kept")

	for _, h := range f.byHashes(t, row) {
		_, _, err := h.lookup()
		assert.ErrorIs(t, err, ca.ErrIssuerNotFound, h.name)
	}
	issuer, found, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
	require.NoError(t, err)
	assert.Equal(t, changed.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli(), "the row of the change")
	assert.Equal(t, changedOcspExpiry, issuer.OcspExpiry())
	assert.Equal(t, 2, f.builds(), "it is built again")
	assert.Equal(t, 3, f.registry.Len())
}
