package backend

import (
	"context"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/protobuf/proto"
)

// loads checks that the CA loads the issuer of the row as it is stored
func (tca *testCA) loads(t *testing.T, id xdb.ID) {
	t.Helper()
	tca.registry.Purge()
	row, err := tca.rows.getIssuer(tca.ctx, id.UInt64())
	require.NoError(t, err)
	_, err = tca.registry.Issuer(tca.ctx, row)
	require.NoError(t, err)
}

// responderInUse is the refusal of a change of a profile that the issuer has
// as its responder
func responderInUse(profile string, issuer *model.Issuer, reason string) string {
	return `conflict: profile "` + profile + `" is the delegated OCSP responder of issuer ` + issuer.Label +
		" (" + issuer.ID.String() + "), which would sign nothing: " + reason
}

// TestService_UpdateIssuer_Responder refuses the settings of an issuer that
// the CA could not load it with: it would sign no certificate and no CRL
func TestService_UpdateIssuer_Responder(t *testing.T) {
	t.Parallel()
	tests := []struct {
		name   string
		status pb.IssuerStatus_Enum
		change pb.IssuerStatus_Enum
		config *pb.IssuerConfig
		err    string
	}{
		{
			name:   "missing",
			status: pb.IssuerStatus_Active,
			config: &pb.IssuerConfig{DelegatedOcspProfile: "nope"},
			err:    `bad_request: invalid config: delegated OCSP profile "nope" is not found`,
		},
		{
			name:   "no longer allowed",
			status: pb.IssuerStatus_Active,
			config: &pb.IssuerConfig{DelegatedOcspProfile: testOCSPProfile},
			err:    `bad_request: invalid config: delegated OCSP profile "ocsp" is not bound to the issuer`,
		},
		{
			name:   "not a responder profile",
			status: pb.IssuerStatus_Active,
			config: &pb.IssuerConfig{DelegatedOcspProfile: testProfile},
			err:    `bad_request: invalid config: issuer "L2_CA": delegated_ocsp_profile "peer" extended key usage must include "ocsp signing"`,
		},
		{
			name:   "archived",
			status: pb.IssuerStatus_Archived,
			config: &pb.IssuerConfig{DelegatedOcspProfile: "nope"},
			err:    `bad_request: invalid config: delegated OCSP profile "nope" is not found`,
		},
		{
			name:   "archived by the same request",
			status: pb.IssuerStatus_Active,
			change: pb.IssuerStatus_Archived,
			config: &pb.IssuerConfig{DelegatedOcspProfile: "nope"},
			err:    `bad_request: invalid config: delegated OCSP profile "nope" is not found`,
		},
		{
			// it is loaded once it is activated, and its profiles may be
			// registered until then
			name:   "pending",
			status: pb.IssuerStatus_Pending,
			config: &pb.IssuerConfig{DelegatedOcspProfile: "nope"},
		},
		{
			name:   "allowed",
			status: pb.IssuerStatus_Active,
			config: &pb.IssuerConfig{AllowedProfiles: []string{testOCSPProfile}, DelegatedOcspProfile: testOCSPProfile},
		},
		{
			name:   "removed",
			status: pb.IssuerStatus_Active,
			config: &pb.IssuerConfig{},
		},
	}
	for _, tc := range tests {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tca := newTestCA(t, gomock.NewController(t))
			tca.rows.update(tca.issuer.ID, func(m *model.Issuer) { m.Status = tc.status })
			if tc.err == "" {
				tca.cadb.EXPECT().UpdateIssuer(gomock.Any(), gomock.Any()).DoAndReturn(
					func(_ context.Context, q *query.UpdateIssuerRequest) (*model.Issuer, error) {
						return tca.rows.update(tca.issuer.ID, func(m *model.Issuer) { m.Config = model.JSON(q.Config) }), nil
					})
			}
			_, err := tca.service().UpdateIssuer(testCtx("42", "1"), &privpb.UpdateIssuerRequest{
				ID:     tca.issuer.ID.String(),
				Status: tc.change,
				Config: tc.config,
			})
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
			} else {
				require.NoError(t, err)
			}
			if tc.status != pb.IssuerStatus_Pending {
				tca.loads(t, tca.issuer.ID)
			}
		})
	}
}

// TestService_DeleteProfile_Responder keeps the profile an issuer has as its
// delegated OCSP responder, without which the CA does not load the issuer
func TestService_DeleteProfile_Responder(t *testing.T) {
	t.Parallel()
	const notFound = `delegated OCSP profile "ocsp" is not found`
	ctx := testCtx("42", "1")
	settings := &pb.IssuerConfig{
		AllowedProfiles:      []string{testOCSPProfile},
		DelegatedOcspProfile: testOCSPProfile,
	}
	orgProfile := func(t *testing.T, tca *testCA) *model.CertificateProfile {
		t.Helper()
		p, err := tca.rows.findProfile(tca.ctx, 1, 0, testOCSPProfile)
		require.NoError(t, err)
		return p
	}
	// remove deletes the profile and expects the DB to be asked to
	remove := func(t *testing.T, tca *testCA, p *model.CertificateProfile) {
		t.Helper()
		tca.cadb.EXPECT().DeleteProfile(gomock.Any(), uint64(1), p.ID.UInt64()).DoAndReturn(tca.rows.deleteProfile)
		_, err := tca.service().DeleteProfile(ctx, &privpb.DeleteProfileRequest{ID: p.ID.String()})
		require.NoError(t, err)
	}

	for _, status := range []pb.IssuerStatus_Enum{pb.IssuerStatus_Pending, pb.IssuerStatus_Active, pb.IssuerStatus_Archived} {
		t.Run(status.String(), func(t *testing.T) {
			t.Parallel()
			tca := newTestCA(t, gomock.NewController(t))
			tca.rows.update(tca.issuer.ID, func(m *model.Issuer) { m.Status = status })
			p := orgProfile(t, tca)
			_, err := tca.service().DeleteProfile(ctx, &privpb.DeleteProfileRequest{ID: p.ID.String()})
			assert.EqualError(t, err, responderInUse(testOCSPProfile, tca.issuer, notFound))
			assert.Zero(t, tca.events.count(pb.EventType_ProfileDeleted))

			// a service without a CA changes the profiles of the same DB
			_, err = tca.noCA().DeleteProfile(ctx, &privpb.DeleteProfileRequest{ID: p.ID.String()})
			assert.EqualError(t, err, responderInUse(testOCSPProfile, tca.issuer, notFound))
		})
	}

	t.Run("destroyed", func(t *testing.T) {
		t.Parallel()
		tca := newTestCA(t, gomock.NewController(t))
		tca.rows.update(tca.issuer.ID, func(m *model.Issuer) { m.Status = pb.IssuerStatus_Destroyed })
		remove(t, tca, orgProfile(t, tca))
	})

	t.Run("the issuer does not load now", func(t *testing.T) {
		t.Parallel()
		tca := newTestCA(t, gomock.NewController(t))
		tca.rows.update(tca.issuer.ID, func(m *model.Issuer) {
			require.NoError(t, m.SetConfig(&pb.IssuerConfig{DelegatedOcspProfile: testOCSPProfile}))
		})
		remove(t, tca, orgProfile(t, tca))
	})

	t.Run("the issuer is on the second page", func(t *testing.T) {
		t.Parallel()
		tca := newTestCA(t, gomock.NewController(t))
		tca.rows.pageResponders(1)
		newer := tca.newChild(t, tca.root, testCAProfile, testOrgID(), xdb.ID(0), "NEWER", pb.AuthorityType_Issuing, settings)
		tca.rows.update(newer.ID, func(m *model.Issuer) {
			require.NoError(t, m.SetConfig(&pb.IssuerConfig{DelegatedOcspProfile: testOCSPProfile}))
		})
		_, err := tca.service().DeleteProfile(ctx, &privpb.DeleteProfileRequest{ID: orgProfile(t, tca).ID.String()})
		assert.EqualError(t, err, responderInUse(testOCSPProfile, tca.issuer, notFound))
	})

	t.Run("of the org for a project", func(t *testing.T) {
		t.Parallel()
		tca := newTestCA(t, gomock.NewController(t))
		tca.rows.update(tca.issuer.ID, func(m *model.Issuer) { m.Status = pb.IssuerStatus_Destroyed })
		issuer := tca.newChild(t, tca.root, testCAProfile, testOrgID(), testProject.ID, "PRJ", pb.AuthorityType_Issuing, settings)
		p := orgProfile(t, tca)
		_, err := tca.service().DeleteProfile(ctx, &privpb.DeleteProfileRequest{ID: p.ID.String()})
		assert.EqualError(t, err, responderInUse(testOCSPProfile, issuer, notFound))

		// a profile of the project takes its place
		tca.addProfile(testOrgID(), testProject.ID, ocspProfileDef(testOCSPProfile))
		remove(t, tca, p)
		tca.loads(t, issuer.ID)
	})

	t.Run("of a project", func(t *testing.T) {
		t.Parallel()
		tca := newTestCA(t, gomock.NewController(t))
		issuer := tca.newChild(t, tca.root, testCAProfile, testOrgID(), testProject.ID, "PRJ", pb.AuthorityType_Issuing, settings)
		p := tca.addProfile(testOrgID(), testProject.ID, ocspProfileDef(testOCSPProfile))
		org := orgProfile(t, tca)
		_, err := tca.rows.deleteProfile(tca.ctx, 1, org.ID.UInt64())
		require.NoError(t, err)
		_, err = tca.service().DeleteProfile(ctx, &privpb.DeleteProfileRequest{ID: p.ID.String()})
		assert.EqualError(t, err, responderInUse(testOCSPProfile, issuer, notFound))

		// the profile of the org takes its place
		tca.addProfile(testOrgID(), xdb.ID(0), ocspProfileDef(testOCSPProfile))
		remove(t, tca, p)
		tca.loads(t, issuer.ID)
	})
}

// TestService_RegisterProfile_Responder refuses a definition that unbinds the
// responder of an issuer: it replaces the profile, or hides the one of the org
// from a project
func TestService_RegisterProfile_Responder(t *testing.T) {
	t.Parallel()
	ctx := testCtx("42", "1")
	settings := &pb.IssuerConfig{
		AllowedProfiles:      []string{testOCSPProfile},
		DelegatedOcspProfile: testOCSPProfile,
	}
	bound := ocspProfileDef(testOCSPProfile)
	bound.IssuerLabel = testRootLabel
	inactive := ocspProfileDef(testOCSPProfile)
	inactive.Status = pb.ItemStatus_Inactive
	longer := ocspProfileDef(testOCSPProfile)
	longer.Expiry = "336h"

	tests := []struct {
		name string
		def  *pb.CertProfile
		err  string
	}{
		{
			name: "bound to another issuer",
			def:  bound,
			err:  `delegated OCSP profile "ocsp" is not bound to the issuer`,
		},
		{
			name: "inactive",
			def:  inactive,
			err:  `delegated OCSP profile "ocsp" is not found`,
		},
		{
			name: "not a responder profile",
			def:  peerProfileDef(testOCSPProfile, model.AnyIssuerLabel, "168h"),
			err:  `delegated_ocsp_profile "ocsp" extended key usage must include "ocsp signing"`,
		},
		{
			name: "another responder profile",
			def:  longer,
		},
	}
	for _, scope := range []struct {
		name      string
		projectID xdb.ID
	}{
		{name: "org"},
		{name: "project", projectID: testProject.ID},
	} {
		for _, tc := range tests {
			t.Run(scope.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				tca := newTestCA(t, gomock.NewController(t))
				issuer := tca.issuer
				if !scope.projectID.IsZero() {
					issuer = tca.newChild(t, tca.root, testCAProfile, testOrgID(), testProject.ID, "PRJ", pb.AuthorityType_Issuing, settings)
				}
				if tc.err == "" {
					storeProfile(tca, nil)
				}
				req := &privpb.RegisterProfileRequest{Profile: proto.CloneOf(tc.def)}
				if !scope.projectID.IsZero() {
					req.ProjectID = "201"
				}
				_, err := tca.service().RegisterProfile(ctx, req)
				if tc.err != "" {
					require.Error(t, err)
					assert.ErrorContains(t, err, responderInUse(testOCSPProfile, issuer, ""))
					assert.ErrorContains(t, err, tc.err)
					assert.Zero(t, tca.events.count(pb.EventType_ProfileRegistered))
				} else {
					require.NoError(t, err)
				}
				tca.loads(t, issuer.ID)
			})
		}
	}

	t.Run("an issuer that does not load now", func(t *testing.T) {
		t.Parallel()
		tca := newTestCA(t, gomock.NewController(t))
		tca.rows.update(tca.issuer.ID, func(m *model.Issuer) {
			require.NoError(t, m.SetConfig(&pb.IssuerConfig{DelegatedOcspProfile: "later"}))
		})
		def := peerProfileDef("later", testIssuerLabel, "168h")
		storeProfile(tca, nil)
		_, err := tca.service().RegisterProfile(ctx, &privpb.RegisterProfileRequest{Profile: def})
		require.NoError(t, err, "the profile breaks nothing")
	})
}

// TestService_Responder_Failures reports a DB that fails, and changes nothing
func TestService_Responder_Failures(t *testing.T) {
	t.Parallel()
	ctx := testCtx("42", "1")
	tca := newTestCA(t, gomock.NewController(t))
	tca.rows.failResponders(errors.New("db down"))
	svc := tca.service()

	_, err := svc.DeleteProfile(ctx, &privpb.DeleteProfileRequest{ID: tca.peer.ID.String()})
	assert.EqualError(t, err, "unexpected: unable to find the issuers of the profile")
	_, err = svc.RegisterProfile(ctx, &privpb.RegisterProfileRequest{Profile: peerProfileDef(testProfile, testIssuerLabel, "1h")})
	assert.EqualError(t, err, "unexpected: unable to find the issuers of the profile")
}

// TestService_UpdateIssuer_ResponderCached checks the settings against the
// profiles of the DB: another instance deleted the one this instance has in
// memory
func TestService_UpdateIssuer_ResponderCached(t *testing.T) {
	t.Parallel()
	tca := newTestCA(t, gomock.NewController(t))
	tca.loads(t, tca.issuer.ID)
	tca.dropResponder(t)

	_, err := tca.service().UpdateIssuer(testCtx("42", "1"), &privpb.UpdateIssuerRequest{
		ID: tca.issuer.ID.String(),
		Config: &pb.IssuerConfig{
			AllowedProfiles:      []string{testOCSPProfile},
			DelegatedOcspProfile: testOCSPProfile,
		},
	})
	assert.EqualError(t, err, `bad_request: invalid config: delegated OCSP profile "ocsp" is not found`)
}

// responderGone is the refusal of an operation that lost the responder of its
// issuer after it was prepared
const responderGone = `conflict: invalid config of issuer L2_CA: delegated OCSP profile "ocsp" is not found`

// dropResponder deletes the responder profile of the org, as a request that
// commits before the one of the test takes the lock of the org
func (tca *testCA) dropResponder(t *testing.T) {
	t.Helper()
	p, err := tca.rows.findProfile(tca.ctx, 1, 0, testOCSPProfile)
	require.NoError(t, err)
	_, err = tca.rows.deleteProfile(tca.ctx, 1, p.ID.UInt64())
	require.NoError(t, err)
}

// TestService_UpdateIssuer_ResponderChanged checks the stored issuer in the
// transaction: what the preparation saw may have changed
func TestService_UpdateIssuer_ResponderChanged(t *testing.T) {
	t.Parallel()
	ctx := testCtx("42", "1")
	settings := &pb.IssuerConfig{
		AllowedProfiles:      []string{testOCSPProfile},
		DelegatedOcspProfile: testOCSPProfile,
	}
	// update expects the change of the row, after what another request did
	update := func(tca *testCA, before func(m *model.Issuer)) {
		tca.cadb.EXPECT().UpdateIssuer(gomock.Any(), gomock.Any()).DoAndReturn(
			func(_ context.Context, q *query.UpdateIssuerRequest) (*model.Issuer, error) {
				return tca.rows.update(tca.issuer.ID, func(m *model.Issuer) {
					before(m)
					m.Config = model.JSON(q.Config)
				}), nil
			})
	}

	t.Run("the profile is deleted", func(t *testing.T) {
		t.Parallel()
		tca := newTestCA(t, gomock.NewController(t))
		update(tca, func(*model.Issuer) {})
		svc := New(&beforeTx{CaDb: tca.cadb, run: func() { tca.dropResponder(t) }}, tca.orgsdb, newFakeAuthorizer(), tca.registry)
		_, err := svc.UpdateIssuer(ctx, &privpb.UpdateIssuerRequest{ID: tca.issuer.ID.String(), Config: settings})
		assert.EqualError(t, err, responderGone)
		assert.Zero(t, tca.events.count(pb.EventType_IssuerUpdated))
	})

	t.Run("the issuer is activated", func(t *testing.T) {
		t.Parallel()
		tca := newTestCA(t, gomock.NewController(t))
		tca.dropResponder(t)
		tca.rows.update(tca.issuer.ID, func(m *model.Issuer) { m.Status = pb.IssuerStatus_Pending })
		update(tca, func(m *model.Issuer) { m.Status = pb.IssuerStatus_Active })
		_, err := tca.service().UpdateIssuer(ctx, &privpb.UpdateIssuerRequest{ID: tca.issuer.ID.String(), Config: settings})
		assert.EqualError(t, err, responderGone)
		assert.Zero(t, tca.events.count(pb.EventType_IssuerUpdated))
	})
}

// beforeTx is a DB where another request commits before a transaction starts
type beforeTx struct {
	db.CaDb
	run func()
}

func (f *beforeTx) WithAuthorityTx(ctx context.Context, orgID uint64, exclusive bool, run func(db.AuthorityTx) error) error {
	f.run()
	return f.CaDb.WithAuthorityTx(ctx, orgID, exclusive, run)
}

// TestService_ReplaceIssuer_ResponderChanged refuses a renewal whose issuer
// lost its responder after the request was checked, before a key is made for it
func TestService_ReplaceIssuer_ResponderChanged(t *testing.T) {
	t.Parallel()
	for _, method := range replaceMethods {
		t.Run(method.name, func(t *testing.T) {
			t.Parallel()
			r := newRenewal(t, true)
			settings := &pb.IssuerConfig{
				AllowedProfiles:      []string{testOCSPProfile},
				DelegatedOcspProfile: testOCSPProfile,
			}
			if !method.config {
				pending := r.newPending(t, testOrgID(), xdb.ID(0), testIssuerLabel)
				r.rows.update(pending.ID, func(m *model.Issuer) { require.NoError(t, m.SetConfig(settings)) })
			}
			r.svc = New(&beforeTx{CaDb: r.cadb, run: func() { r.dropResponder(t) }}, r.orgsdb, newFakeAuthorizer(), r.registry)
			before, made := r.keyCount(t), r.prov.made.Load()
			_, err := method.call(t, r, r.ctx, &replaceRequest{
				label:     testIssuerLabel,
				typ:       pb.AuthorityType_Issuing,
				config:    settings,
				replaceID: r.issuer.ID.String(),
			})
			assert.EqualError(t, err, responderGone)
			assert.Equal(t, before, r.keyCount(t), "no key is left")
			assert.Equal(t, made, r.prov.made.Load(), "no key is made")
			assert.Zero(t, r.events.count(pb.EventType_IssuerRegistered))
			assert.Zero(t, r.events.count(pb.EventType_IssuerActivated))
		})
	}
}
