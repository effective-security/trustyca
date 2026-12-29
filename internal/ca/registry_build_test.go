package ca_test

import (
	"context"
	"crypto"
	"runtime"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// callerOrg is another org than the one of heldFixture, and
	// callerProject a project
	callerOrg     = 2
	callerProject = 201
)

// built is what a lookup of an issuer returned
type built struct {
	issuer *authority.Issuer
	err    error
}

// TestRegistry_BuildNotShared covers a request that begins after an
// invalidation has returned, while the build of a request that began before
// it is still on its way. It waits for that build and does not take what it
// built, from what was read before the change: it builds the issuer again,
// from what the DB has, and that one is kept. The request that began before
// gets the issuer it built.
func TestRegistry_BuildNotShared(t *testing.T) {
	t.Parallel()
	noProject := xdb.ID(0)
	changes := []struct {
		name string
		// profile is true when the profile of the responder changes, and
		// false when the settings of the issuer do
		profile bool
	}{
		{name: "the profile of the responder", profile: true},
		{name: "the settings of the issuer"},
	}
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
	for _, change := range changes {
		for _, tc := range lookups {
			t.Run(change.name+", "+tc.name, func(t *testing.T) {
				t.Parallel()
				f := newHeldFixture(t)
				row := f.responder()
				joined := f.joined()
				// the build of the issuer reads the profile of its responder
				build := f.held.hold(1, readFindProfile, ocspProfile)
				release := sync.OnceFunc(func() { close(build.release) })
				defer release()
				first := make(chan built, 1)
				go func() {
					issuer, err := f.resolve()
					first <- built{issuer: issuer, err: err}
				}()
				requireHeld(t, build, first)

				if change.profile {
					f.profile(f.org, noProject, responderDef(ocspProfile, changedExpiry))
					f.registry.InvalidateProfile(f.org, noProject, ocspProfile)
				} else {
					f.changeSettings(row)
				}
				// current reports whether the issuer is the one of the change
				current := func(issuer *authority.Issuer) bool {
					if change.profile {
						return responderExpiryOf(t, issuer, ocspProfile) == changedExpiry
					}
					return issuer.OcspExpiry() == changedOcspExpiry
				}

				// the request that begins now waits for the build
				second := make(chan built, 1)
				go func() {
					issuer, err := tc.lookup(f, row)
					second <- built{issuer: issuer, err: err}
				}()
				awaitRequests(t, joined, 2, second)
				release()

				before, after := <-first, <-second
				require.NoError(t, before.err)
				require.NoError(t, after.err)
				assert.False(t, current(before.issuer), "the request beside the change has the issuer it built")
				assert.NotSame(t, before.issuer, after.issuer)
				assert.True(t, current(after.issuer), "the request after the invalidation has the issuer of the change")
				assert.Equal(t, 2, f.builds(), "the issuer was built again")
				assert.Zero(t, f.registry.Builds())

				// and that one is kept
				again, _, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
				require.NoError(t, err)
				assert.Same(t, after.issuer, again)
				assert.Equal(t, 2, f.builds())
			})
		}
	}
}

// TestRegistry_BuildNotShared_NewerRow covers a request that waits for the
// build of an issuer with a newer row than the one the build has: another
// instance changed the issuer, which nothing invalidates here, and the
// request read the row afterwards. It does not take the issuer of the older
// row: it builds the one of its row, which replaces the other in memory.
func TestRegistry_BuildNotShared_NewerRow(t *testing.T) {
	t.Parallel()
	f := newHeldFixture(t)
	row := f.responder()
	joined := f.joined()
	build := f.held.hold(1, readFindProfile, ocspProfile)
	release := sync.OnceFunc(func() { close(build.release) })
	defer release()
	first := make(chan built, 1)
	go func() {
		issuer, err := f.resolve()
		first <- built{issuer: issuer, err: err}
	}()
	requireHeld(t, build, first)

	cfg, err := row.GetConfig()
	require.NoError(t, err)
	cfg.OcspExpiry = changedOcspExpiry.String()
	later := f.changedElsewhere(row, cfg)
	second := make(chan built, 1)
	var found *model.Issuer
	go func() {
		issuer, read, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
		found = read
		second <- built{issuer: issuer, err: err}
	}()
	awaitRequests(t, joined, 2, second)
	release()

	before, after := <-first, <-second
	require.NoError(t, before.err)
	require.NoError(t, after.err)
	assert.NotEqual(t, changedOcspExpiry, before.issuer.OcspExpiry(), "the issuer of the older row")
	assert.Equal(t, changedOcspExpiry, after.issuer.OcspExpiry(), "the issuer of the newer row")
	assert.Equal(t, later.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli())
	assert.Equal(t, 2, f.builds())
	again, err := f.registry.Issuer(f.ctx, later)
	require.NoError(t, err)
	assert.Same(t, after.issuer, again, "the issuer of the newer row is the one in memory")
}

// TestRegistry_BuildHeld_OlderRow covers a request that waits for the build
// of a request with an older row of the issuer. Another instance changed the
// issuer between the reads of the two, which invalidates nothing here, so
// both asked under one generation; and something else of the org is
// invalidated while the first one builds, so its issuer is not kept and the
// build holds it for the requests that wait. The generation of that build
// covers the request that waits, and the issuer that it holds is older than
// the row of that request: it does not answer it, and the request builds
// the issuer from its own row.
func TestRegistry_BuildHeld_OlderRow(t *testing.T) {
	t.Parallel()
	f := newHeldFixture(t)
	row := f.responder()
	joined := f.joined()
	// the build of the first request reads the profile of the responder
	build := f.held.hold(1, readFindProfile, ocspProfile)
	release := sync.OnceFunc(func() { close(build.release) })
	defer release()
	first := make(chan built, 1)
	go func() {
		issuer, err := f.registry.Issuer(f.ctx, row)
		first <- built{
			issuer: issuer,
			err:    err,
		}
	}()
	requireHeld(t, build, first)

	cfg, err := row.GetConfig()
	require.NoError(t, err)
	cfg.OcspExpiry = changedOcspExpiry.String()
	changed := f.changedElsewhere(row, cfg)
	second := make(chan built, 1)
	go func() {
		issuer, err := f.registry.Issuer(f.ctx, changed)
		second <- built{
			issuer: issuer,
			err:    err,
		}
	}()
	awaitRequests(t, joined, 2, second)
	f.registry.InvalidateProfile(f.org, xdb.ID(0), otherLabel)
	release()

	older := <-first
	require.NoError(t, older.err)
	assert.NotEqual(t, changedOcspExpiry, older.issuer.OcspExpiry(), "the first request built from the row it read")
	newer := <-second
	require.NoError(t, newer.err)
	assert.Equal(t, changedOcspExpiry, newer.issuer.OcspExpiry(), "the request that waited has a newer row: it does not take the older issuer")
	assert.Equal(t, 2, f.builds(), "it builds")
	assert.Zero(t, f.registry.Len(), "neither is kept: both asked before the invalidation")
	assert.Zero(t, f.registry.Builds())
}

// retiredIssuer is an issuer in memory that a test retires
type retiredIssuer struct {
	registry *ca.Registry
	held     *heldDb
	// row is the row of the issuer, and other the one of another issuer of
	// its org
	row   *model.Issuer
	other *model.Issuer
	// retire makes the issuer in memory one that is built again
	retire func()
}

// TestRegistry_NotKept_RetiredStays covers a retired issuer in memory, of a
// key provider that was replaced or of a responder profile that changed,
// when the issuer that a lookup builds in its place is not kept: the org
// invalidated something else while the lookup read the row. The retired
// issuer stays in memory, where it still says which row a hash of an OCSP
// request names, so the next lookup by a hash finds the issuer and builds it
// again.
func TestRegistry_NotKept_RetiredStays(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name  string
		setup func(t *testing.T) *retiredIssuer
	}{
		{
			name: "a changed responder profile",
			setup: func(t *testing.T) *retiredIssuer {
				f := newHeldFixture(t)
				return &retiredIssuer{
					registry: f.registry,
					held:     f.held,
					row:      f.responder(),
					other:    f.h.issuer,
					retire: func() {
						f.registry.InvalidateProfile(f.org, xdb.ID(0), ocspProfile)
					},
				}
			},
		},
		{
			name: "a replaced key provider",
			setup: func(t *testing.T) *retiredIssuer {
				f := newCloseFixture(t)
				return &retiredIssuer{
					registry: f.registry,
					held:     f.held,
					row:      f.own,
					other:    f.soft,
					retire: func() {
						require.NoError(t, f.orgs.Refresh(f.ctx, f.active(f.row, accessKey(accountANext))))
					},
				}
			},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := tc.setup(t)
			ctx := t.Context()
			retired, err := c.registry.Issuer(ctx, c.row)
			require.NoError(t, err)
			c.retire()
			nameHash, keyHash := ocspHashes(t, c.row)

			// the hash names the retired issuer, whose row is read again
			var first *authority.Issuer
			c.held.during(t, readGetIssuerBySKID, c.row.Skid, func() {
				first, _, err = c.registry.IssuerByKeyHash(ctx, crypto.SHA256, keyHash)
			}, func() {
				c.registry.InvalidateIssuer(c.other)
			})
			require.NoError(t, err)
			assert.NotSame(t, retired, first, "the lookup built the issuer again")
			assert.Equal(t, 1, c.registry.Len(), "the retired issuer is still the one in memory")

			again, found, err := c.registry.IssuerByNameHash(ctx, crypto.SHA256, nameHash)
			require.NoError(t, err, "the retired issuer says which row the hash names")
			assert.Equal(t, c.row.ID.UInt64(), found.ID.UInt64())
			assert.NotSame(t, retired, again)
			assert.NotSame(t, first, again, "the issuer that was not kept is built again")

			// that one is kept, and found with no read
			reads := c.held.count(readGetIssuerBySKID, c.row.Skid)
			same, _, err := c.registry.IssuerByKeyHash(ctx, crypto.SHA256, keyHash)
			require.NoError(t, err)
			assert.Same(t, again, same)
			assert.Equal(t, reads, c.held.count(readGetIssuerBySKID, c.row.Skid))
		})
	}
}

// TestRegistry_FailedBuild covers the build of an issuer that fails, here for
// the profile of its responder, which is gone. The failure is remembered for
// a short time, for the row: the requests that waited for the build get it and
// build nothing, and so do the lookups that follow, so the key provider and
// the DB are not asked again for each of them. What may have changed the
// outcome forgets the failure, and the next request builds: an invalidation
// of the issuer, or of a profile of its org.
func TestRegistry_FailedBuild(t *testing.T) {
	t.Parallel()
	const requests = 8
	f := newHeldFixture(t)
	row := f.responder()
	id := row.ID.UInt64()
	profile, err := f.db.FindProfile(f.ctx, f.org.UInt64(), 0, ocspProfile)
	require.NoError(t, err)
	_, err = f.db.DeleteProfile(f.ctx, f.org.UInt64(), profile.ID.UInt64())
	require.NoError(t, err)
	const notFound = "is not found"

	joined := f.joined()
	// the build reads the profile, and finds none: its read is held
	build := f.held.hold(1, readFindProfile, ocspProfile)
	release := sync.OnceFunc(func() { close(build.release) })
	defer release()
	returned := make(chan error, requests)
	for range requests {
		go func() {
			_, err := f.registry.Issuer(f.ctx, row)
			returned <- err
		}()
	}
	awaitRequests(t, joined, requests, returned)
	requireHeld(t, build, returned)
	release()
	for range requests {
		require.ErrorContains(t, <-returned, notFound, "the failure of the one build")
	}
	assert.Equal(t, 1, f.builds(), "the requests that waited built nothing")
	assert.Zero(t, f.registry.Builds())
	assert.Zero(t, f.registry.Len())

	// the lookups that follow, by the row and by its label: the row of a
	// caller is read, since it says what the issuer is now, and nothing else
	rowReads := f.held.count(readGetIssuer, idArg(id))
	_, err = f.registry.Issuer(f.ctx, row)
	require.ErrorContains(t, err, notFound)
	_, err = f.resolve()
	require.ErrorContains(t, err, notFound)
	assert.Equal(t, 1, f.builds(), "the profile of the responder is not read again")
	assert.Equal(t, rowReads+1, f.held.count(readGetIssuer, idArg(id)), "one read of the row of the caller")

	// an invalidation of the issuer: the next lookup builds, and fails
	f.registry.InvalidateIssuer(row)
	_, err = f.registry.Issuer(f.ctx, row)
	require.ErrorContains(t, err, notFound)
	assert.Equal(t, 2, f.builds())
	_, err = f.registry.Issuer(f.ctx, row)
	require.ErrorContains(t, err, notFound)
	assert.Equal(t, 2, f.builds())

	// the profile is there again: its invalidation forgets the failure
	f.profile(f.org, xdb.ID(0), ocspProfileDef(ocspProfile))
	f.registry.InvalidateProfile(f.org, xdb.ID(0), ocspProfile)
	issuer, err := f.registry.Issuer(f.ctx, row)
	require.NoError(t, err)
	require.NotNil(t, issuer)
	assert.Equal(t, 3, f.builds())
	assert.Equal(t, 1, f.registry.Len())
}

// TestRegistry_FailedBuild_RequestEnded covers a build that fails for a
// request whose context has ended: the failure may be of that request alone,
// so it is not remembered, and the next request builds for itself
func TestRegistry_FailedBuild_RequestEnded(t *testing.T) {
	t.Parallel()
	f := newHeldFixture(t)
	row := f.responder()
	profile, err := f.db.FindProfile(f.ctx, f.org.UInt64(), 0, ocspProfile)
	require.NoError(t, err)
	_, err = f.db.DeleteProfile(f.ctx, f.org.UInt64(), profile.ID.UInt64())
	require.NoError(t, err)

	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	f.held.during(t, readFindProfile, ocspProfile, func() {
		_, err := f.registry.Issuer(ctx, row)
		assert.ErrorContains(t, err, "is not found")
	}, cancel)
	require.Equal(t, 1, f.builds())

	_, err = f.registry.Issuer(f.ctx, row)
	require.ErrorContains(t, err, "is not found")
	assert.Equal(t, 2, f.builds(), "the next request builds")
	_, err = f.registry.Issuer(f.ctx, row)
	require.ErrorContains(t, err, "is not found")
	assert.Equal(t, 2, f.builds(), "and its failure is remembered")
}

// TestRegistry_FailedBuild_Forgotten covers what ends the memory of a build
// that failed, beside the invalidations of the issuer and of a profile
// (TestRegistry_FailedBuild): its time, a later version of the row, and
// Purge. The next lookup builds then.
func TestRegistry_FailedBuild_Forgotten(t *testing.T) {
	t.Parallel()
	const notFound = "is not found"
	// failed returns a registry that remembers the failure of the build of
	// the issuer of the row
	failed := func(t *testing.T) (f *heldFixture, row *model.Issuer, advance func(time.Duration)) {
		f = newHeldFixture(t)
		advance = f.registry.ClockFailures()
		row = f.responder()
		f.deleteResponderProfile(t)
		for range 2 {
			_, err := f.registry.Issuer(f.ctx, row)
			require.ErrorContains(t, err, notFound)
		}
		require.Equal(t, 1, f.builds(), "the failure is remembered")
		return f, row, advance
	}

	t.Run("its time", func(t *testing.T) {
		t.Parallel()
		f, row, advance := failed(t)
		advance(ca.BuildFailureTTL - time.Second)
		_, err := f.registry.Issuer(f.ctx, row)
		require.ErrorContains(t, err, notFound)
		assert.Equal(t, 1, f.builds(), "not yet")
		advance(2 * time.Second)
		_, err = f.registry.Issuer(f.ctx, row)
		require.ErrorContains(t, err, notFound)
		assert.Equal(t, 2, f.builds())
	})

	t.Run("a later version of the row", func(t *testing.T) {
		t.Parallel()
		f, row, _ := failed(t)
		// another instance changed the row, and nothing was invalidated here
		later, err := f.db.UpdateIssuer(f.ctx, &query.UpdateIssuerRequest{
			ID:     row.ID.UInt64(),
			OrgID:  row.OrgID.UInt64(),
			Status: pb.IssuerStatus_Active,
		})
		require.NoError(t, err)
		require.True(t, later.UpdatedAt.UTC().After(row.UpdatedAt.UTC()))
		_, err = f.registry.Issuer(f.ctx, later)
		require.ErrorContains(t, err, notFound)
		assert.Equal(t, 2, f.builds(), "the later row is built")
		_, err = f.registry.Issuer(f.ctx, row)
		require.ErrorContains(t, err, notFound)
		assert.Equal(t, 2, f.builds(), "the row before it has the failure of the later one")
	})

	t.Run("purge", func(t *testing.T) {
		t.Parallel()
		f, row, _ := failed(t)
		f.registry.Purge()
		_, err := f.registry.Issuer(f.ctx, row)
		require.ErrorContains(t, err, notFound)
		assert.Equal(t, 2, f.builds())
	})

	// a later version of the row was built and kept: the failure of the
	// version before it is over, also when that issuer has left memory
	t.Run("a later version that was built", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		expire := f.registry.ClockIssuers(heldTTL)
		row := f.responder()
		f.deleteResponderProfile(t)
		_, err := f.registry.Issuer(f.ctx, row)
		require.ErrorContains(t, err, notFound)
		require.Equal(t, 1, f.builds())

		f.profile(f.org, xdb.ID(0), ocspProfileDef(ocspProfile))
		later, err := f.db.UpdateIssuer(f.ctx, &query.UpdateIssuerRequest{
			ID:     row.ID.UInt64(),
			OrgID:  row.OrgID.UInt64(),
			Status: pb.IssuerStatus_Active,
		})
		require.NoError(t, err)
		_, err = f.registry.Issuer(f.ctx, later)
		require.NoError(t, err)
		require.Equal(t, 2, f.builds())

		expire(heldTTL + time.Second)
		_, err = f.registry.Issuer(f.ctx, row)
		require.NoError(t, err, "the row is read and built again")
		assert.Equal(t, 3, f.builds())
	})

	// the failure is of the issuer of an org: a row with the ID and another
	// org is not answered with it
	t.Run("the row of another org", func(t *testing.T) {
		t.Parallel()
		f, row, _ := failed(t)
		forged := *row
		forged.OrgID = xdb.NewID(row.OrgID.UInt64() + 1)
		_, err := f.registry.Issuer(f.ctx, &forged)
		require.ErrorIs(t, err, ca.ErrIssuerNotFound)
		assert.Equal(t, 1, f.builds())
	})
}

// TestRegistry_FailedBuild_Invalidated covers a build that fails while an
// invalidation of the issuer ends beside it: what it read may be older than
// the mutation, so its failure is not remembered, as its issuer would not be
// kept, and the next lookup builds
func TestRegistry_FailedBuild_Invalidated(t *testing.T) {
	t.Parallel()
	const notFound = "is not found"
	f := newHeldFixture(t)
	row := f.responder()
	f.deleteResponderProfile(t)

	f.held.during(t, readFindProfile, ocspProfile, func() {
		_, err := f.registry.Issuer(f.ctx, row)
		assert.ErrorContains(t, err, notFound)
	}, func() {
		f.registry.InvalidateIssuer(row)
	})
	require.Equal(t, 1, f.builds())

	_, err := f.registry.Issuer(f.ctx, row)
	require.ErrorContains(t, err, notFound)
	assert.Equal(t, 2, f.builds(), "the next lookup builds")
}

// deniedClient is the client of a key provider whose account refuses the
// read of a key
type deniedClient struct {
	*cloudClient
}

func (c *deniedClient) GetKey(context.Context, string) (crypto.PrivateKey, error) {
	return nil, errors.WithStack(&cloudError{code: kmsDeniedCode})
}

// TestRegistry_FailedBuild_ProviderChanged covers an issuer whose build
// failed with the key provider of its org, when the provider is changed
// here: the failure was of the provider before, so the lookup that follows
// builds with the new one, as it did before failures were remembered
func TestRegistry_FailedBuild_ProviderChanged(t *testing.T) {
	const (
		org = 1
		id  = 11
	)
	var denied atomic.Bool
	f := newOrgFixture(t, func(cfg *ca.OrgKeyProvidersConfig) {
		load := cfg.Load
		cfg.RetireDelay = time.Hour
		cfg.Load = func(tc cryptoprov.TokenConfig, creds *cryptoprov.Credentials) (cryptoprov.Provider, error) {
			prov, err := load(tc, creds)
			if err != nil || !denied.Load() {
				return prov, err
			}
			return &deniedClient{cloudClient: prov.(*cloudClient)}, nil
		}
	})
	row := f.provider(id, org, ownKMS, accountA)
	issuer := f.ownRoot(org, ownKMS, ownLabel)
	// fail returns the error of a lookup of the issuer with a provider that
	// the account refuses, which the registry remembers
	fail := func() {
		t.Helper()
		denied.Store(true)
		row = f.active(row, accessKey(accountANext))
		require.NoError(t, f.orgs.Refresh(f.ctx, row))
		for range 2 {
			_, err := f.registry.Issuer(f.ctx, issuer)
			require.ErrorContains(t, err, "cloud says no")
		}
		denied.Store(false)
	}

	// the credentials are replaced by ones that the account takes
	fail()
	row = f.active(row, accessKey(accountA))
	require.NoError(t, f.orgs.Refresh(f.ctx, row))
	built, err := f.registry.Issuer(f.ctx, issuer)
	require.NoError(t, err, "the failure was of the provider before")
	require.NotNil(t, built)

	// the provider is forgotten, and loaded again from its row
	fail()
	f.orgs.Forget(org, id)
	_, err = f.registry.Issuer(f.ctx, issuer)
	require.NoError(t, err, "the failure was of the provider before")
}

// TestRegistry_FailedBuild_RowChangedElsewhere covers an issuer whose build
// failed and that another instance archives, destroys or deletes then, with
// nothing invalidated here: a caller with the row from before is answered by
// the row that the DB has, as without a failure, and not by the failure
func TestRegistry_FailedBuild_RowChangedElsewhere(t *testing.T) {
	t.Parallel()
	failed := func(t *testing.T) (*heldFixture, *model.Issuer) {
		f := newHeldFixture(t)
		row := f.responder()
		f.deleteResponderProfile(t)
		_, err := f.registry.Issuer(f.ctx, row)
		require.ErrorContains(t, err, "is not found")
		require.Equal(t, 1, f.builds())
		return f, row
	}

	t.Run("destroyed", func(t *testing.T) {
		t.Parallel()
		f, row := failed(t)
		f.db.setIssuerStatus(row.ID, pb.IssuerStatus_Destroyed)
		_, err := f.registry.Issuer(f.ctx, row)
		require.ErrorIs(t, err, ca.ErrIssuerNotActive)
		assert.Equal(t, 1, f.builds())
	})

	t.Run("archived", func(t *testing.T) {
		t.Parallel()
		f, row := failed(t)
		f.archivedElsewhere(row)
		_, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{
			OrgID:   f.org,
			Profile: responderPeer,
			Issuer:  row,
		})
		require.ErrorIs(t, err, ca.ErrIssuerNotActive, "an Archived issuer does not sign")
		assert.Equal(t, 1, f.builds())
	})

	t.Run("deleted", func(t *testing.T) {
		t.Parallel()
		f, row := failed(t)
		f.db.deleteIssuer(row.ID)
		_, err := f.registry.Issuer(f.ctx, row)
		require.ErrorIs(t, err, ca.ErrIssuerNotFound)
		assert.Equal(t, 1, f.builds())
	})
}

// TestRegistry_BuildWait_Context covers a request that waits for the build of
// an issuer when its context ends: it returns with the error of its context
// and leaves the build, which goes on for the request that builds
func TestRegistry_BuildWait_Context(t *testing.T) {
	t.Parallel()
	f := newHeldFixture(t)
	row := f.responder()
	id := row.ID.UInt64()

	joined := f.joined()
	build := f.held.hold(1, readFindProfile, ocspProfile)
	release := sync.OnceFunc(func() { close(build.release) })
	defer release()
	built := make(chan error, 1)
	go func() {
		_, err := f.registry.Issuer(f.ctx, row)
		built <- err
	}()
	requireHeld(t, build, built)

	ctx, cancel := context.WithCancel(f.ctx)
	defer cancel()
	waited := make(chan error, 1)
	go func() {
		_, err := f.registry.Issuer(ctx, row)
		waited <- err
	}()
	awaitRequests(t, joined, 2, waited)
	cancel()
	var ended error
	require.Eventually(t, func() bool {
		select {
		case ended = <-waited:
			return true
		default:
			return false
		}
	}, 5*time.Second, time.Millisecond, "the request waits for the build after its context ended")
	require.ErrorIs(t, ended, context.Canceled)
	assert.Equal(t, 1, f.registry.BuildRequests(id), "the request left the build")

	release()
	require.NoError(t, <-built)
	assert.Equal(t, 1, f.builds())
	assert.Equal(t, 1, f.registry.Len())
	assert.Zero(t, f.registry.Builds())

	// a context that has ended builds nothing either
	f.registry.InvalidateIssuer(row)
	_, err := f.registry.Issuer(ctx, row)
	require.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, 1, f.builds())
}

// TestRegistry_CallerRow covers the lookups with a row that the caller of
// the registry read (Issuer, and Resolve for a request that names its issuer
// by ID): the row says which issuer and which version the caller has, and the
// registry builds the issuer from the row that it reads by the ID itself
func TestRegistry_CallerRow(t *testing.T) {
	t.Parallel()
	// resolve is the lookup of a request that names the issuer by its row
	resolve := func(f *heldFixture, row *model.Issuer) (*ca.Resolution, error) {
		return f.registry.Resolve(f.ctx, &ca.ResolveRequest{
			OrgID:   f.org,
			Profile: peerProfile,
			Issuer:  row,
		})
	}
	reads := func(f *heldFixture, row *model.Issuer) int {
		return f.held.count(readGetIssuer, idArg(row.ID.UInt64()))
	}

	t.Run("memory serves with no read", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		row := f.h.issuer
		issuer, err := f.registry.Issuer(f.ctx, row)
		require.NoError(t, err)
		require.Equal(t, 1, reads(f, row), "the build reads the row")
		for range burstSize {
			again, err := f.registry.Issuer(f.ctx, row)
			require.NoError(t, err)
			require.Same(t, issuer, again)
			res, err := resolve(f, row)
			require.NoError(t, err)
			require.Same(t, issuer, res.Issuer)
		}
		assert.Equal(t, 1, reads(f, row), "a request that memory serves reads nothing")
	})

	t.Run("a later version", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		row := f.h.issuer
		cfg, err := row.GetConfig()
		require.NoError(t, err)
		cfg.OcspExpiry = changedOcspExpiry.String()
		// another instance changed the issuer after the caller read the row
		later := f.changedElsewhere(row, cfg)
		res, err := resolve(f, row)
		require.NoError(t, err)
		assert.Equal(t, later.UpdatedAt.UnixMilli(), res.Row.UpdatedAt.UnixMilli(), "the row the registry read")
		assert.Equal(t, changedOcspExpiry, res.Issuer.OcspExpiry())
		assert.NotSame(t, row, res.Row, "the row of the caller is not the one in memory")
		issuer, err := f.registry.Issuer(f.ctx, row)
		require.NoError(t, err)
		assert.Same(t, res.Issuer, issuer)
	})

	t.Run("not in the DB", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		gone := *f.h.issuer
		gone.ID = xdb.NewID(999999)
		_, err := f.registry.Issuer(f.ctx, &gone)
		assert.ErrorIs(t, err, ca.ErrIssuerNotFound)
		_, err = resolve(f, &gone)
		assert.ErrorIs(t, err, ca.ErrIssuerNotFound)
		assert.Zero(t, f.registry.Len())
	})

	// the ID is the one of an issuer of another org, or of another project,
	// than the row says: the issuer is not found, whether it is in memory or
	// not, and a request of the tenant that the row names does not sign with
	// it
	tenants := []struct {
		name string
		// org and project are true when the row names another one than the
		// issuer has
		org     bool
		project bool
	}{
		{
			name: "of another org",
			org:  true,
		},
		{
			name:    "of another project",
			project: true,
		},
		{
			name:    "of a project of another org",
			org:     true,
			project: true,
		},
	}
	for _, tc := range tenants {
		for _, warm := range []bool{false, true} {
			name := tc.name + ", cold"
			if warm {
				name = tc.name + ", in memory"
			}
			t.Run(name, func(t *testing.T) {
				t.Parallel()
				f := newHeldFixture(t)
				row := f.h.issuer
				// the org that the row names has the profile too, and an
				// issuer with the label
				theirs := xdb.NewID(callerOrg)
				f.fixture.org(theirs)
				kept := 0
				if warm {
					_, err := f.registry.Issuer(f.ctx, row)
					require.NoError(t, err)
					kept = 1
				}
				other := *row
				if tc.org {
					other.OrgID = theirs
				}
				if tc.project {
					other.ProjectID = xdb.NewID(callerProject)
				}
				_, err := f.registry.Issuer(f.ctx, &other)
				assert.ErrorIs(t, err, ca.ErrIssuerNotFound)
				_, err = f.registry.Resolve(f.ctx, &ca.ResolveRequest{
					OrgID:     other.OrgID,
					ProjectID: other.ProjectID,
					Profile:   peerProfile,
					Issuer:    &other,
				})
				assert.ErrorIs(t, err, ca.ErrIssuerNotFound)
				assert.Equal(t, kept, f.registry.Len())
			})
		}
	}

	// the row is the one of an issuer that does not sign for the scope of
	// the request: of another org, or of a project when the request is of
	// another one or of none. A label of the scope does not resolve to it.
	t.Run("the scope of the request", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		theirs := f.fixture.org(xdb.NewID(callerOrg)).issuer
		// an issuer of a project, and a profile of the org that names its
		// label
		const label, profile = "PRJ", "project-peer"
		ownProject := xdb.NewID(callerProject)
		project := f.child(f.h.root, caProfile, f.org, ownProject, label, pb.AuthorityType_Issuing, nil)
		f.profile(f.org, xdb.ID(0), peerProfileDef(profile, label, "24h"))
		tests := []struct {
			name    string
			project xdb.ID
			profile string
			issuer  *model.Issuer
			err     error
		}{
			{
				name:    "the issuer of another org with the label",
				profile: peerProfile,
				issuer:  theirs,
				err:     ca.ErrIssuerNotFound,
			},
			{
				name:    "the issuer of a project, for the org",
				profile: profile,
				issuer:  project,
				err:     ca.ErrIssuerNotFound,
			},
			{
				name:    "the issuer of a project, for another project",
				project: xdb.NewID(callerProject + 1),
				profile: profile,
				issuer:  project,
				err:     ca.ErrIssuerNotFound,
			},
			{
				name:    "the issuer of the project",
				project: ownProject,
				profile: profile,
				issuer:  project,
			},
			{
				name:    "the issuer of the org, for a project",
				project: ownProject,
				profile: peerProfile,
				issuer:  f.h.issuer,
			},
		}
		for _, warm := range []bool{false, true} {
			for _, tc := range tests {
				res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{
					OrgID:     f.org,
					ProjectID: tc.project,
					Profile:   tc.profile,
					Issuer:    tc.issuer,
				})
				if tc.err != nil {
					assert.ErrorIs(t, err, tc.err, "%s, in memory: %t", tc.name, warm)
					continue
				}
				if assert.NoError(t, err, "%s, in memory: %t", tc.name, warm) {
					assert.Equal(t, tc.issuer.Skid, res.Issuer.SubjectKID(), tc.name)
				}
			}
			// every issuer is in memory now
			for _, row := range []*model.Issuer{theirs, project, f.h.issuer} {
				_, err := f.registry.Issuer(f.ctx, row)
				require.NoError(t, err)
			}
		}
	})

	t.Run("the DB fails", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		f.db.ErrOn = readGetIssuer
		_, err := f.registry.Issuer(f.ctx, f.h.issuer)
		require.Error(t, err)
		assert.NotErrorIs(t, err, ca.ErrIssuerNotFound)
		assert.ErrorContains(t, err, "unable to find issuer")
		assert.Zero(t, f.registry.Len())
	})

	t.Run("invalidated beside the read", func(t *testing.T) {
		t.Parallel()
		f := newHeldFixture(t)
		row := f.h.issuer
		var issuer *authority.Issuer
		var err error
		// the registry has the row, and then the issuer changes
		f.held.during(t, readGetIssuer, idArg(row.ID.UInt64()), func() {
			issuer, err = f.registry.Issuer(f.ctx, row)
		}, func() {
			f.changeSettings(row)
		})
		require.NoError(t, err)
		assert.NotEqual(t, changedOcspExpiry, issuer.OcspExpiry(), "the lookup has the issuer of the row it read")
		assert.Zero(t, f.registry.Len(), "it is not kept")

		again, err := f.registry.Issuer(f.ctx, row)
		require.NoError(t, err)
		assert.Equal(t, changedOcspExpiry, again.OcspExpiry())
		assert.Equal(t, 1, f.registry.Len())
	})
}

// TestRegistry_NotKept_KeyProvider covers the key provider of an org that
// the build of an issuer loads when the issuer is not kept: the provider is
// in the memory of the key providers as that of a kept issuer is, serves the
// next build with no other client, and is closed once, by Close. A registry
// that is closed during such a build closes within its limit, and the build
// leaves no client open.
func TestRegistry_NotKept_KeyProvider(t *testing.T) {
	t.Parallel()

	t.Run("the next build", func(t *testing.T) {
		t.Parallel()
		f := newCloseFixture(t)
		// the build loads the provider again
		f.orgs.Forget(closeOrg, closeProvider)
		opened := len(f.counted.closes())
		var issuer *authority.Issuer
		var err error
		f.rows.during(t, readGetKeyProvider, idArg(closeProvider), func() {
			issuer, err = f.registry.Issuer(f.ctx, f.own)
		}, func() {
			f.registry.InvalidateIssuer(f.own)
		})
		require.NoError(t, err)
		assert.Zero(t, f.registry.Len(), "the issuer is not kept")
		assert.Len(t, f.counted.closes(), opened+1, "the build opened one client")

		again, err := f.registry.Issuer(f.ctx, f.own)
		require.NoError(t, err)
		assert.NotSame(t, issuer, again)
		assert.Equal(t, 1, f.registry.Len())
		assert.Len(t, f.counted.closes(), opened+1, "the next build has the provider of the first")

		require.NoError(t, f.registry.Close())
		assert.Zero(t, f.cloud.open())
		for i, closes := range f.counted.closes() {
			assert.Equal(t, int32(1), closes, "client %d", i)
		}
	})

	t.Run("closed during the build", func(t *testing.T) {
		t.Parallel()
		f := newCloseFixture(t)
		f.orgs.Forget(closeOrg, closeProvider)
		var err error
		f.rows.during(t, readGetKeyProvider, idArg(closeProvider), func() {
			_, err = f.registry.Issuer(f.ctx, f.own)
		}, func() {
			f.registry.InvalidateIssuer(f.own)
			assert.NoError(t, f.registry.Close(), "Close does not wait for the build")
		})
		assert.ErrorIs(t, err, ca.ErrOrgKeyProvidersClosed)
		assert.Zero(t, f.registry.Len())
		assert.Zero(t, f.registry.Builds())
		assert.Zero(t, f.cloud.open(), "the build left a client open")
	})
}

// TestRegistry_BuildsRace runs the lookups of three issuers of an org, one of
// which does not build, and the pages of the CRL publisher, against
// invalidations, purges and the changes of one writer: for the race detector,
// over the builds of the issuers, their requests and the generations. Once
// the invalidation of a change has returned, every lookup of the writer
// answers with the row of the change, also while the publisher builds the
// issuers of a page that it listed before, and when the lookups are over no
// build is left.
func TestRegistry_BuildsRace(t *testing.T) {
	t.Parallel()
	f := newHeldFixture(t)
	org, noProject := f.org, xdb.ID(0)
	issuer := f.h.issuer
	responder := f.responder()
	// an issuer whose responder profile does not exist: its builds fail
	broken := f.responderRoot(org, noProject, "BROKEN", otherResponder)
	_, keyHash := ocspHashes(t, issuer)

	const (
		readers = 12
		// the writer makes up to rounds changes, for as long as budget
		rounds = 100
		budget = time.Second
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
				switch i % 6 {
				case 0:
					_, err = f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: peerProfile})
				case 1:
					_, _, err = f.registry.IssuerBySKID(f.ctx, issuer.Skid)
				case 2:
					_, err = f.registry.Issuer(f.ctx, issuer)
				case 3:
					_, err = f.registry.Resolve(f.ctx, &ca.ResolveRequest{
						OrgID:   org,
						Profile: responderPeer,
						Issuer:  responder,
					})
				case 4:
					// a hash finds the issuer only while it is in memory
					_, _, err = f.registry.IssuerByKeyHash(f.ctx, crypto.SHA256, keyHash)
					if err != nil && !assert.ErrorIs(t, err, ca.ErrIssuerNotFound) {
						return
					}
					err = nil
				default:
					_, err = f.registry.Issuer(f.ctx, broken)
					if !assert.ErrorContains(t, err, "is not found") {
						return
					}
					err = nil
				}
				if !assert.NoError(t, err) {
					return
				}
			}
		})
	}
	// the pages of the CRL publisher: the issuers of their rows are built
	// from what was listed, and the one that does not build fails alone
	pub := ca.NewCrlPublisher(f.held, f.registry)
	wg.Go(func() {
		for !stopped() {
			res, err := pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{
				OrgID: org,
				Force: true,
			})
			if !assert.NoError(t, err) || !assert.Equal(t, 1, res.Failed) {
				return
			}
		}
	})
	// the invalidations of other requests of the org
	wg.Go(func() {
		for n := 0; !stopped(); n++ {
			f.registry.InvalidateIssuer(responder)
			f.registry.InvalidateProfile(org, noProject, ocspProfile)
			if n%16 == 0 {
				f.registry.Purge()
			}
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

	deadline := time.Now().Add(budget)
	row := issuer
	for round := 0; round < rounds && time.Now().Before(deadline); round++ {
		cfg, err := row.GetConfig()
		require.NoError(t, err)
		cfg.OcspExpiry = (time.Duration(round+1) * time.Hour).String()
		changed := f.changedElsewhere(row, cfg)
		f.registry.InvalidateIssuer(changed)
		version := changed.UpdatedAt.UnixMilli()

		_, found, err := f.registry.IssuerBySKID(f.ctx, issuer.Skid)
		require.NoError(t, err)
		require.Equal(t, version, found.UpdatedAt.UnixMilli(), "round %d: the issuer of the key identifier", round)
		// with the row that the caller read before the change
		res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{
			OrgID:   org,
			Profile: peerProfile,
			Issuer:  row,
		})
		require.NoError(t, err)
		require.Equal(t, version, res.Row.UpdatedAt.UnixMilli(), "round %d: the issuer of a request with a row", round)
		built, err := f.registry.Issuer(f.ctx, row)
		require.NoError(t, err)
		require.Equal(t, cfg.OcspExpiry, built.OcspExpiry().String(), "round %d: the issuer of a row", round)
		row = changed
	}
	finish()
	assert.Zero(t, f.registry.Builds(), "a build was left")
}
