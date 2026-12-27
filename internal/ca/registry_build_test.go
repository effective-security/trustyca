package ca_test

import (
	"crypto"
	"runtime"
	"sync"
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

// TestRegistry_FailedBuild covers the requests that wait for the build of an
// issuer that fails, here for the profile of its responder, which is gone.
// The failure is the one of the request that built: it wakes one of the
// requests that wait, which builds for itself and fails for itself, while the
// others still wait. So no two builds run at once, and no request gets the
// failure of another one, which may be of that request alone.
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

	joined := f.joined()
	// every build reads the profile, and finds none: the read of the build
	// that is on its way is held
	build := f.held.hold(1, readFindProfile, ocspProfile)
	release := func() {}
	defer func() { release() }()
	hold := func(h *heldReads) {
		release = sync.OnceFunc(func() { close(h.release) })
	}
	hold(build)
	returned := make(chan error, requests)
	for range requests {
		go func() {
			_, err := f.registry.Issuer(f.ctx, row)
			returned <- err
		}()
	}
	awaitRequests(t, joined, requests, returned)
	for i := 1; i <= requests; i++ {
		requireHeld(t, build, returned)
		require.Equal(t, i, f.builds(), "one build at a time")
		require.Equal(t, requests-i+1, f.registry.BuildRequests(id), "the other requests still wait")
		end := release
		if i < requests {
			build = f.held.hold(1, readFindProfile, ocspProfile)
			hold(build)
		}
		end()
		err := <-returned
		require.ErrorContains(t, err, "is not found", "the request has the failure of its own build")
	}
	assert.Equal(t, requests, f.builds(), "every request built once")
	assert.Zero(t, f.registry.Builds())
	assert.Zero(t, f.registry.Len())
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
