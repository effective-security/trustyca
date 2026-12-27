package ca_test

import (
	"context"
	"slices"
	"strconv"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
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
// invalidated before the publisher builds the issuer. The rows of the page
// may be older than the change then: the publisher lists the page again, as
// it lists any page, with one read of its current CRLs, and no issuer is
// built from the row that the page had. No row is read alone, and no CRL.
// The CRL is signed by the issuer of the change, which is kept; an issuer
// that was archived is published with the Archived ones, and one that was
// destroyed or deleted is not listed any more: no CRL of it is signed, and
// it does not count as a failure.
func TestCrlPublisher_PublishCrls_Invalidated(t *testing.T) {
	t.Parallel()
	active, archived := pb.IssuerStatus_Active, pb.IssuerStatus_Archived
	changes := []struct {
		name   string
		status pb.IssuerStatus_Enum
		// deleted is true when the issuer is deleted
		deleted bool
		// gone is the error of a lookup of the issuer by its key identifier
		// when it publishes no CRL after the change
		gone error
		// pages is the number of the pages that have issuers: each reads
		// its current CRLs once
		pages int
	}{
		{
			name:  "the settings",
			pages: 2,
		},
		{
			name:   "archived",
			status: archived,
			pages:  3,
		},
		{
			name:   "destroyed",
			status: pb.IssuerStatus_Destroyed,
			gone:   ca.ErrIssuerNotActive,
			pages:  2,
		},
		{
			name:    "deleted",
			deleted: true,
			gone:    ca.ErrIssuerNotFound,
			pages:   2,
		},
	}
	for _, tc := range changes {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newHeldFixture(t)
			row := f.h.issuer
			pub := ca.NewCrlPublisher(f.held, f.registry)
			var res *ca.PublishCrlsResult
			var err error
			var changed *model.Issuer
			f.db.ResetCalls()
			f.held.during(t, readListIssuers, active.String(), func() {
				res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: f.org})
			}, func() {
				switch {
				case tc.deleted:
					f.db.deleteIssuer(row.ID)
					f.registry.InvalidateIssuer(row)
				case tc.status == pb.IssuerStatus_Unknown:
					changed = f.changeSettings(row)
				default:
					changed = f.changeStatus(row, tc.status)
				}
			})
			require.NoError(t, err)
			assert.Zero(t, res.Failed)
			pages := []listedPage{firstPage(active), firstPage(active), firstPage(archived)}
			assert.Equal(t, pages, f.held.listed(), "the page is listed again from its first issuer, once: its org invalidated since")
			assert.Equal(t, tc.pages, f.db.Calls(readGetCrls), "one read of the current CRLs for a page")
			assert.Zero(t, f.db.Calls(readGetIssuer), "no read of a row")
			assert.Zero(t, f.db.Calls(readGetCrl), "no read of the CRL of an issuer")
			if tc.gone != nil {
				assert.Len(t, res.Crls, 1, "the root")
				assert.Zero(t, res.Skipped, "the issuer is not listed any more")
				_, err = f.db.GetCrl(f.ctx, row.Skid)
				assert.True(t, xdb.IsNotFoundError(err), "no CRL is stored: %v", err)
				assert.Equal(t, 1, f.registry.Len(), "the root")
				for _, h := range f.byHashes(t, row) {
					_, _, err := h.lookup()
					assert.ErrorIs(t, err, ca.ErrIssuerNotFound, h.name)
				}
				_, _, err = f.registry.IssuerBySKID(f.ctx, row.Skid)
				assert.ErrorIs(t, err, tc.gone)
				return
			}
			assert.Len(t, res.Crls, 2, "the root and the issuer")
			assert.Equal(t, 2, f.registry.Len(), "the issuers of the rows that were listed again are kept")
			issuer, found, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
			require.NoError(t, err)
			assert.Equal(t, changed.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli(), "the row of the change")
			if tc.status == pb.IssuerStatus_Unknown {
				assert.Equal(t, changedOcspExpiry, issuer.OcspExpiry(), "the settings of the change")
			}

			// the next pages are listed after the change: none is listed
			// again
			res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: f.org, Force: true})
			require.NoError(t, err)
			assert.Len(t, res.Crls, 2)
			assert.Equal(t, 2, f.registry.Len())
			assert.Equal(t, append(pages, firstPage(active), firstPage(archived)), f.held.listed())
			assert.Zero(t, f.db.Calls(readGetIssuer))
			assert.Zero(t, f.db.Calls(readGetCrl))
		})
	}
}

// TestCrlPublisher_PublishCrls_InvalidatedBesideBuild covers a page of
// several issuers when an issuer of its org is invalidated in the middle of
// it: while the publisher builds an issuer from the row of the page, under
// the generation that was taken before the page was listed. The CRL is
// signed, by a run that built beside the change, and the issuer is not kept.
// The issuers before it were built from the rows of the page and stay. The
// run goes on with a page that it lists after that issuer: one list and one
// read of the current CRLs more than the pages, and no read of a row.
func TestCrlPublisher_PublishCrls_InvalidatedBesideBuild(t *testing.T) {
	t.Parallel()
	active, archived := pb.IssuerStatus_Active, pb.IssuerStatus_Archived
	f := newHeldFixture(t)
	row := f.responder()
	// the newest issuers of the org: the first of its page, before the
	// one that is built beside the change
	const newer = 2
	for i := range newer {
		f.root(f.org, xdb.ID(0), "NEWER"+strconv.Itoa(i), nil)
	}
	pub := ca.NewCrlPublisher(f.held, f.registry)
	var res *ca.PublishCrlsResult
	var err error
	var changed *model.Issuer
	f.db.ResetCalls()
	// the build of the issuer reads the profile of its responder
	f.held.during(t, readFindProfile, ocspProfile, func() {
		res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: f.org})
	}, func() {
		changed = f.changeSettings(row)
	})
	require.NoError(t, err)
	assert.Zero(t, res.Failed)
	if assert.Len(t, res.Crls, newer+3) {
		assert.Equal(t, row.Skid, res.Crls[newer].Ikid, "the issuer that was built beside the change")
	}
	assert.Equal(t, 1, f.builds(), "the generation was the one of the page when the build began")
	pages := []listedPage{firstPage(active), pageAfter(active, row), firstPage(archived)}
	assert.Equal(t, pages, f.held.listed(), "the issuers that follow are listed again, after the one that is finished")
	assert.Equal(t, 2, f.db.Calls(readGetCrls), "one read of the current CRLs for a page")
	assert.Zero(t, f.db.Calls(readGetIssuer), "no read of a row")
	assert.Zero(t, f.db.Calls(readGetCrl), "no read of the CRL of an issuer")
	assert.Equal(t, newer+2, f.registry.Len(), "the issuer of the row of the page is not kept")

	for _, h := range f.byHashes(t, row) {
		_, _, err := h.lookup()
		assert.ErrorIs(t, err, ca.ErrIssuerNotFound, h.name)
	}
	issuer, found, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
	require.NoError(t, err)
	assert.Equal(t, changed.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli(), "the row of the change")
	assert.Equal(t, changedOcspExpiry, issuer.OcspExpiry())
	assert.Equal(t, 2, f.builds(), "it is built again")
	assert.Equal(t, newer+3, f.registry.Len())
}

// TestCrlPublisher_PublishCrls_InvalidatedAfterCheck covers an invalidation
// that ends after the registry found the generation of a page unchanged and
// before it builds the issuer of the row: the issuer is built under the
// generation that was taken before the page was listed, not under one that
// is taken at the build, so it is not kept, and the lookups that follow find
// the row of the change.
func TestCrlPublisher_PublishCrls_InvalidatedAfterCheck(t *testing.T) {
	t.Parallel()
	active, archived := pb.IssuerStatus_Active, pb.IssuerStatus_Archived
	f := newHeldFixture(t)
	// the newest issuer of the org: the first of its page
	row := f.responder()
	var changed *model.Issuer
	f.registry.OnListed(func() {
		if changed == nil {
			changed = f.changeSettings(row)
		}
	})
	res, err := ca.NewCrlPublisher(f.held, f.registry).PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: f.org})
	require.NoError(t, err)
	require.NotNil(t, changed, "the registry found the generation of the page unchanged")
	assert.Zero(t, res.Failed)
	assert.Len(t, res.Crls, 3)
	assert.Equal(t, 1, f.builds(), "the issuer of the row of the page, beside the change")
	assert.Equal(t, 2, f.registry.Len(), "it is not kept")
	pages := []listedPage{firstPage(active), pageAfter(active, row), firstPage(archived)}
	assert.Equal(t, pages, f.held.listed(), "the issuers that follow are listed again")

	issuer, found, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
	require.NoError(t, err)
	assert.Equal(t, changed.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli(), "the row of the change")
	assert.Equal(t, changedOcspExpiry, issuer.OcspExpiry())
	assert.Equal(t, 2, f.builds(), "it is built again")
}

// listingDb is a heldDb whose lists of issuers each fail with what fail
// returns for the request, when it returns an error, and are otherwise
// followed by what listed does, when the publisher has the rows: an
// invalidation, which supersedes them. Either is nil for nothing.
type listingDb struct {
	*heldDb
	fail   func(req *query.ListIssuersRequest) error
	listed func(req *query.ListIssuersRequest)
}

func (d *listingDb) ListIssuers(ctx context.Context, req *query.ListIssuersRequest) (*model.IssuerResult, error) {
	if d.fail != nil {
		err := d.fail(req)
		if err != nil {
			return nil, err
		}
	}
	res, err := d.heldDb.ListIssuers(ctx, req)
	if d.listed != nil {
		d.listed(req)
	}
	return res, err
}

// crlsDb is a heldDb whose first read of the current CRLs of a page is
// followed by what then does, when the publisher has the CRLs: what another
// publisher stores between the listing of a page and its issuers
type crlsDb struct {
	*heldDb
	then func()
}

func (d *crlsDb) GetCrls(ctx context.Context, ikids []string) ([]*model.Crl, error) {
	res, err := d.heldDb.GetCrls(ctx, ikids)
	if d.then != nil {
		then := d.then
		d.then = nil
		then()
	}
	return res, err
}

// TestCrlPublisher_PublishCrls_InvalidatedAgain covers a run of the
// publisher under a steady stream of invalidations of its org: every list of
// the publisher is superseded by one when it returns. The run lists a page
// again from one issuer a fixed number of times, not for ever: after that
// the registry reads the row of that issuer by its ID, as the row of any
// caller, and the run goes on with the next issuer, where it may restart
// again. Every CRL is published by an issuer of a row that no invalidation
// superseded, and an issuer that was deleted when its row is read is
// skipped.
func TestCrlPublisher_PublishCrls_InvalidatedAgain(t *testing.T) {
	t.Parallel()
	active, archived := pb.IssuerStatus_Active, pb.IssuerStatus_Archived
	f := newHeldFixture(t)
	rows := []*model.Issuer{f.h.issuer, f.h.root}
	const more = 3
	for i := range more {
		rows = slices.Insert(rows, 0, f.root(f.org, xdb.ID(0), "MORE"+strconv.Itoa(i), nil))
	}
	// deleted is the issuer that another instance deletes when the run has
	// listed it for the last time: its row is read alone, and is not there
	deleted := rows[1]
	invalidations, beforeDeleted := 0, 0
	pub := ca.NewCrlPublisher(&listingDb{
		heldDb: f.held,
		listed: func(req *query.ListIssuersRequest) {
			invalidations++
			if req.Cursor.LastID() == rows[0].ID.UInt64() {
				beforeDeleted++
				if beforeDeleted == ca.PageRestarts {
					f.db.deleteIssuer(deleted.ID)
				}
			}
			f.registry.InvalidateProfile(f.org, xdb.ID(0), otherLabel)
		},
	}, f.registry)

	f.db.ResetCalls()
	res, err := pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: f.org})
	require.NoError(t, err)
	assert.Zero(t, res.Failed)
	assert.Len(t, res.Crls, len(rows)-1)
	assert.Equal(t, 1, res.Skipped, "the issuer that was deleted")
	// the first page and its restarts, then the restarts after each issuer
	// but the last, which has none after it
	pages := slices.Repeat([]listedPage{firstPage(active)}, 1+ca.PageRestarts)
	for _, row := range rows[:len(rows)-1] {
		pages = append(pages, slices.Repeat([]listedPage{pageAfter(active, row)}, ca.PageRestarts)...)
	}
	pages = append(pages, firstPage(archived))
	listed := f.held.listed()
	assert.Equal(t, pages, listed, "a page is listed again from one issuer a fixed number of times")
	assert.Equal(t, len(listed), invalidations, "an invalidation for each list")
	for _, row := range rows {
		assert.Equal(t, 1, f.held.count(readGetIssuer, idArg(row.ID.UInt64())), "then its row is read once: %s", row.Label)
	}
	assert.Zero(t, f.db.Calls(readGetCrl), "no read of the CRL of an issuer")
	assert.Equal(t, len(rows)-1, f.registry.Len(), "the issuers of the rows that the registry read are kept")

	// from memory then: an issuer in memory serves a row whatever the
	// generation of its page
	f.db.ResetCalls()
	res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: f.org, Force: true})
	require.NoError(t, err)
	assert.Len(t, res.Crls, len(rows)-1)
	assert.Equal(t, append(listed, firstPage(active), firstPage(archived)), f.held.listed(), "no page is listed again")
	assert.Zero(t, f.db.Calls(readGetIssuer))
}

// TestCrlPublisher_PublishCrls_InvalidatedBesideRestart covers a change of
// an issuer that is invalidated while the publisher lists a page again: the
// generations of that listing were taken before it, so its rows are
// superseded in their turn, and the page is listed once more. No issuer is
// built from a row that an invalidation superseded, and none is read alone.
func TestCrlPublisher_PublishCrls_InvalidatedBesideRestart(t *testing.T) {
	t.Parallel()
	active, archived := pb.IssuerStatus_Active, pb.IssuerStatus_Archived
	f := newHeldFixture(t)
	row := f.h.issuer
	var changed *model.Issuer
	lists := 0
	pub := ca.NewCrlPublisher(&listingDb{
		heldDb: f.held,
		listed: func(req *query.ListIssuersRequest) {
			if req.Status != active {
				return
			}
			lists++
			switch lists {
			case 1:
				// the page is superseded when the publisher has it
				f.registry.InvalidateProfile(f.org, xdb.ID(0), otherLabel)
			case 2:
				// and so is the one that it lists again
				changed = f.changeSettings(row)
			}
		},
	}, f.registry)

	f.db.ResetCalls()
	res, err := pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: f.org})
	require.NoError(t, err)
	require.NotNil(t, changed)
	assert.Zero(t, res.Failed)
	assert.Len(t, res.Crls, 2)
	pages := []listedPage{firstPage(active), firstPage(active), firstPage(active), firstPage(archived)}
	assert.Equal(t, pages, f.held.listed(), "the page is listed again after each invalidation")
	assert.Zero(t, f.db.Calls(readGetIssuer), "no read of a row")
	assert.Zero(t, f.db.Calls(readGetCrl), "no read of the CRL of an issuer")
	assert.Equal(t, 2, f.registry.Len(), "the issuers of the last listing are kept")

	f.db.ResetCalls()
	issuer, found, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
	require.NoError(t, err)
	assert.Zero(t, f.db.Calls(readGetIssuerBySKID), "from memory")
	assert.Equal(t, changed.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli(), "the row of the change")
	assert.Equal(t, changedOcspExpiry, issuer.OcspExpiry())
}

// TestCrlPublisher_PublishCrls_RestartFails covers a page that an
// invalidation superseded when the list of the page that replaces it fails:
// the run ends with that error, as it does when the first list of a page
// fails, and does not go on with the rows that it has. The issuer that was
// changed, the next one of the page, is not built from its row of before the
// change: nothing of it is in memory, and the lookups that follow find the
// row of the change.
func TestCrlPublisher_PublishCrls_RestartFails(t *testing.T) {
	t.Parallel()
	active := pb.IssuerStatus_Active
	f := newHeldFixture(t)
	// the page has the issuer, then the root
	root := f.h.root
	var changed *model.Issuer
	lists := 0
	pub := ca.NewCrlPublisher(&listingDb{
		heldDb: f.held,
		fail: func(*query.ListIssuersRequest) error {
			lists++
			if lists == 2 {
				return errors.New("the DB does not answer")
			}
			return nil
		},
		listed: func(*query.ListIssuersRequest) {
			if changed == nil {
				// the page is superseded when the publisher has it
				changed = f.changeSettings(root)
			}
		},
	}, f.registry)

	res, err := pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: f.org})
	assert.ErrorContains(t, err, "unable to list issuers: the DB does not answer")
	require.NotNil(t, res)
	assert.Empty(t, res.Crls)
	assert.Zero(t, res.Failed, "the failure is the one of the run")
	assert.Equal(t, []listedPage{firstPage(active)}, f.held.listed(), "the list that failed is the second, and the last")
	assert.Zero(t, f.registry.Len(), "no issuer is built from a row of the page")

	issuer, found, err := f.registry.IssuerBySKID(f.ctx, root.Skid)
	require.NoError(t, err)
	assert.Equal(t, changed.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli(), "the row of the change")
	assert.Equal(t, changedOcspExpiry, issuer.OcspExpiry())
}

// TestCrlPublisher_PublishCrls_OtherPublisher covers another publisher that
// stores the CRL of an issuer after the run read the current CRLs of its
// page, when the page is then listed again because of an invalidation: the
// rows and the current CRLs of the new listing are of one read each, in that
// order, so the run sees the CRL of the other publisher, which is not due,
// and signs none: the CRL number of the issuer grew by one, not by two.
func TestCrlPublisher_PublishCrls_OtherPublisher(t *testing.T) {
	t.Parallel()
	f := newHeldFixture(t)
	// the page has the issuer, then the root; neither has a CRL
	row, root := f.h.issuer, f.h.root
	var other *model.Crl
	pub := ca.NewCrlPublisher(&crlsDb{
		heldDb: f.held,
		then: func() {
			// the publisher of another instance, with a registry of its own
			crl, published, err := ca.NewCrlPublisher(f.db, f.fixture.registry).PublishCrl(f.ctx, row, false)
			require.NoError(t, err)
			require.True(t, published)
			other = crl
			f.registry.InvalidateProfile(f.org, xdb.ID(0), otherLabel)
		},
	}, f.registry)

	f.db.ResetCalls()
	res, err := pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: f.org})
	require.NoError(t, err)
	require.NotNil(t, other)
	assert.Zero(t, res.Failed)
	if assert.Len(t, res.Crls, 1, "the CRL of the root") {
		assert.Equal(t, root.Skid, res.Crls[0].Ikid)
	}
	assert.Equal(t, 1, res.Skipped, "the CRL of the other publisher is not due")
	for _, m := range []*model.Issuer{row, root} {
		assert.Zero(t, f.held.count(readGetIssuer, idArg(m.ID.UInt64())), "no read of a row by the registry of the run: %s", m.Label)
	}
	assert.Equal(t, 1, f.db.Calls(readGetCrl), "the one of the other publisher, and none of this run")

	stored, err := f.db.GetIssuer(f.ctx, row.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, row.CrlNumber+1, stored.CrlNumber, "the CRL number grew by one")
	current, err := f.db.GetCrl(f.ctx, row.Skid)
	require.NoError(t, err)
	assert.Equal(t, other.Pem, current.Pem, "the CRL of the other publisher is the current one")
	assert.EqualValues(t, other.CrlNumber, current.CrlNumber)
}
