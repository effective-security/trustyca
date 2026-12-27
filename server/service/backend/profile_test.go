package backend

import (
	"context"
	"strings"
	"testing"

	"github.com/effective-security/trustyca/privpb"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/protobuf/proto"
)

// storeProfile is the RegisterProfile expectation that stores the row after
// the assertions on it
func storeProfile(tca *testCA, check func(m *model.CertificateProfile)) {
	tca.cadb.EXPECT().RegisterProfile(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, m *model.CertificateProfile) (*model.CertificateProfile, error) {
			if check != nil {
				check(m)
			}
			return tca.rows.addProfile(m), nil
		})
}

func TestService_RegisterProfile(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	ctx := testCtx("42", "1")
	valid := func() *privpb.RegisterProfileRequest {
		return &privpb.RegisterProfileRequest{
			ProjectID: "201",
			Profile:   peerProfileDef("server", testIssuerLabel, "24h"),
		}
	}

	_, err := svc.RegisterProfile(ctx, nil)
	assert.EqualError(t, err, "bad_request: missing profile")
	_, err = svc.RegisterProfile(ctx, &privpb.RegisterProfileRequest{})
	assert.EqualError(t, err, "bad_request: missing profile")
	req := valid()
	req.Profile.Label = " "
	_, err = svc.RegisterProfile(ctx, req)
	assert.EqualError(t, err, "bad_request: missing profile label")
	req.Profile.Label = strings.Repeat("x", model.MaxLenForLabel+1)
	_, err = svc.RegisterProfile(ctx, req)
	assert.EqualError(t, err, "bad_request: invalid profile label length")
	req = valid()
	req.Profile.IssuerLabel = ""
	_, err = svc.RegisterProfile(ctx, req)
	assert.EqualError(t, err, "bad_request: missing issuer label")
	req.Profile.IssuerLabel = strings.Repeat("x", model.MaxLenForLabel+1)
	_, err = svc.RegisterProfile(ctx, req)
	assert.EqualError(t, err, "bad_request: invalid issuer label length")
	req = valid()
	req.Profile.Expiry = ""
	_, err = svc.RegisterProfile(ctx, req)
	assert.EqualError(t, err, "bad_request: invalid profile: no expiry set")
	req = valid()
	req.Profile.AllowedExtensions = []string{"x"}
	_, err = svc.RegisterProfile(ctx, req)
	assert.EqualError(t, err, "bad_request: invalid AllowedExtensions OID: x")
	_, err = svc.RegisterProfile(testCtx("42", ""), valid())
	assert.EqualError(t, err, "forbidden: org not selected")
	req = valid()
	req.ProjectID = "301"
	_, err = svc.RegisterProfile(ctx, req)
	assert.EqualError(t, err, "not_found: project not found")
	// a definition that the database does not store is refused before it is
	// asked: the mock expects no call yet
	req = valid()
	req.Profile.Description = "TLS\x00server"
	_, err = svc.RegisterProfile(ctx, req)
	assert.EqualError(t, err, "bad_request: invalid config: a NUL character or bytes that are not UTF-8")

	storeProfile(tca, func(m *model.CertificateProfile) {
		assert.Equal(t, uint64(1), m.OrgID.UInt64())
		assert.Equal(t, uint64(201), m.ProjectID.UInt64())
		assert.Equal(t, "server", m.Label)
		assert.Equal(t, testIssuerLabel, m.IssuerLabel)
		assert.Equal(t, pb.ItemStatus_Active, m.Status)
		def, err := m.Pb()
		require.NoError(t, err)
		assert.Equal(t, "24h", def.Expiry)
		assert.Equal(t, []string{"2.5.29.17"}, def.AllowedExtensions)
	})
	res, err := svc.RegisterProfile(ctx, valid())
	require.NoError(t, err)
	assert.NotEmpty(t, res.ID)
	assert.Equal(t, "1", res.OrgID)
	assert.Equal(t, "201", res.ProjectID)
	assert.Equal(t, "server", res.Label)
	assert.Equal(t, testIssuerLabel, res.IssuerLabel)
	assert.Equal(t, "24h", res.Expiry)
	assert.Equal(t, pb.ItemStatus_Active, res.Status)
	evt := tca.events.last(pb.EventType_ProfileRegistered)
	require.NotNil(t, evt)
	assert.Equal(t, res.ID, evt.ReferenceID.String())
	assert.Equal(t, uint64(201), evt.ProjectID.UInt64())
	assert.Contains(t, evt.Description.String(), `profile "server" registered for issuer "L2_CA"`)

	// the new project profile is used by the next signing of the project
	before, err := tca.registry.Resolve(tca.ctx, &core.ResolveRequest{OrgID: testOrgID(), ProjectID: testProject.ID, Profile: testProfile})
	require.NoError(t, err)
	assert.Equal(t, tca.peer.ID.UInt64(), before.ProfileRow.ID.UInt64())
	storeProfile(tca, nil)
	_, err = svc.RegisterProfile(ctx, &privpb.RegisterProfileRequest{ProjectID: "201", Profile: peerProfileDef(testProfile, testIssuerLabel, "1h")})
	require.NoError(t, err)
	after, err := tca.registry.Resolve(tca.ctx, &core.ResolveRequest{OrgID: testOrgID(), ProjectID: testProject.ID, Profile: testProfile})
	require.NoError(t, err)
	assert.NotEqual(t, tca.peer.ID.UInt64(), after.ProfileRow.ID.UInt64())
	assert.Equal(t, uint64(201), after.ProfileRow.ProjectID.UInt64())

	tca.cadb.EXPECT().RegisterProfile(gomock.Any(), gomock.Any()).Return(nil, errors.New("db down"))
	_, err = svc.RegisterProfile(ctx, valid())
	assert.EqualError(t, err, "unexpected: failed to register profile")
}

func TestService_GetProfile(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	ctx := testCtx("42", "1")
	org2Peer := tca.addProfile(xdb.NewID(2), xdb.ID(0), peerProfileDef(testProfile, testIssuerLabel, "1h"))

	_, err := svc.GetProfile(ctx, nil)
	assert.EqualError(t, err, "bad_request: missing request")
	_, err = svc.GetProfile(ctx, &privpb.GetProfileRequest{})
	assert.EqualError(t, err, "bad_request: profile ID or label is required")
	_, err = svc.GetProfile(testCtx("42", ""), &privpb.GetProfileRequest{Label: testProfile})
	assert.EqualError(t, err, "forbidden: org not selected")

	res, err := svc.GetProfile(ctx, &privpb.GetProfileRequest{ID: tca.peer.ID.String()})
	require.NoError(t, err)
	assert.Equal(t, testProfile, res.Label)
	assert.Equal(t, testIssuerLabel, res.IssuerLabel)
	assert.Equal(t, "168h", res.Expiry)
	assert.Equal(t, "1", res.OrgID)
	_, err = svc.GetProfile(ctx, &privpb.GetProfileRequest{ID: "bad"})
	assert.EqualError(t, err, "bad_request: invalid profile ID")
	_, err = svc.GetProfile(ctx, &privpb.GetProfileRequest{ID: "9999"})
	assert.EqualError(t, err, "not_found: profile not found")
	_, err = svc.GetProfile(ctx, &privpb.GetProfileRequest{ID: org2Peer.ID.String()})
	assert.EqualError(t, err, "not_found: profile not found", "a profile of another org")

	res, err = svc.GetProfile(ctx, &privpb.GetProfileRequest{Label: testProfile, ProjectID: "201"})
	require.NoError(t, err)
	assert.Equal(t, tca.peer.ID.String(), res.ID, "the org profile serves the project")
	projectPeer := tca.addProfile(testOrgID(), testProject.ID, peerProfileDef(testProfile, testIssuerLabel, "1h"))
	res, err = svc.GetProfile(ctx, &privpb.GetProfileRequest{Label: testProfile, ProjectID: "201"})
	require.NoError(t, err)
	assert.Equal(t, projectPeer.ID.String(), res.ID)
	res, err = svc.GetProfile(ctx, &privpb.GetProfileRequest{Label: testProfile})
	require.NoError(t, err)
	assert.Equal(t, tca.peer.ID.String(), res.ID)
	_, err = svc.GetProfile(ctx, &privpb.GetProfileRequest{Label: "nope"})
	assert.EqualError(t, err, "not_found: profile not found: nope")
	_, err = svc.GetProfile(ctx, &privpb.GetProfileRequest{Label: testProfile, ProjectID: "301"})
	assert.EqualError(t, err, "not_found: project not found")
}

func TestService_ProfileProjectAccess(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	admin := testCtx(orgAdminUser, "1")
	viewer := testCtx(projectViewerUser, "1")
	projectPeer := tca.addProfile(testOrgID(), testProject.ID, peerProfileDef("prj", testIssuerLabel, "1h"))
	siblingPeer := tca.addProfile(testOrgID(), siblingProject.ID, peerProfileDef("sib", testIssuerLabel, "1h"))
	gonePeer := tca.addProfile(testOrgID(), inactiveProject.ID, peerProfileDef("gone", testIssuerLabel, "1h"))

	// a member with a grant in one project reads the org-wide profiles and
	// those of its project; a profile of another project is not found
	res, err := svc.GetProfile(viewer, &privpb.GetProfileRequest{ID: tca.peer.ID.String()})
	require.NoError(t, err)
	assert.Equal(t, testProfile, res.Label)
	res, err = svc.GetProfile(viewer, &privpb.GetProfileRequest{ID: projectPeer.ID.String()})
	require.NoError(t, err)
	assert.Equal(t, "201", res.ProjectID)
	_, err = svc.GetProfile(viewer, &privpb.GetProfileRequest{ID: siblingPeer.ID.String()})
	assert.EqualError(t, err, "not_found: profile not found")
	_, err = svc.GetProfile(viewer, &privpb.GetProfileRequest{ID: gonePeer.ID.String()})
	assert.EqualError(t, err, "not_found: profile not found")
	_, err = svc.GetProfile(admin, &privpb.GetProfileRequest{ID: siblingPeer.ID.String()})
	require.NoError(t, err)
	_, err = svc.GetProfile(testCtx(strangerUser, "1"), &privpb.GetProfileRequest{ID: tca.peer.ID.String()})
	assert.EqualError(t, err, "not_found: profile not found")
	key := apiKeyCtx("1", "201")
	_, err = svc.GetProfile(key, &privpb.GetProfileRequest{ID: tca.peer.ID.String()})
	require.NoError(t, err)
	_, err = svc.GetProfile(key, &privpb.GetProfileRequest{ID: siblingPeer.ID.String()})
	assert.EqualError(t, err, "not_found: profile not found")
	_, err = svc.GetProfile(apiKeyCtx("1", ""), &privpb.GetProfileRequest{ID: siblingPeer.ID.String()})
	require.NoError(t, err)

	// a list without a project covers the org-wide profiles and the
	// projects of the member's grants
	tca.cadb.EXPECT().ListProfiles(gomock.Any(), &query.ListProfilesRequest{
		OrgID:      1,
		ProjectIDs: []uint64{201},
		Limit:      xdb.DefaultPageSize,
	}).Return(&model.CertificateProfileResult{Rows: []*model.CertificateProfile{tca.peer, projectPeer}}, nil)
	list, err := svc.ListProfiles(viewer, &privpb.ListProfilesRequest{})
	require.NoError(t, err)
	assert.Len(t, list.Profiles, 2)
	tca.cadb.EXPECT().ListProfiles(gomock.Any(), &query.ListProfilesRequest{
		OrgID:     1,
		ProjectID: 201,
		Limit:     xdb.DefaultPageSize,
	}).Return(&model.CertificateProfileResult{}, nil)
	_, err = svc.ListProfiles(viewer, &privpb.ListProfilesRequest{ProjectID: "201"})
	require.NoError(t, err)
	tca.cadb.EXPECT().ListProfiles(gomock.Any(), &query.ListProfilesRequest{
		OrgID:      1,
		ProjectIDs: []uint64{},
		Limit:      xdb.DefaultPageSize,
	}).Return(&model.CertificateProfileResult{}, nil)
	_, err = svc.ListProfiles(testCtx(strangerUser, "1"), &privpb.ListProfilesRequest{})
	require.NoError(t, err)
	tca.cadb.EXPECT().ListProfiles(gomock.Any(), &query.ListProfilesRequest{
		OrgID: 1,
		Limit: xdb.DefaultPageSize,
	}).Return(&model.CertificateProfileResult{}, nil)
	_, err = svc.ListProfiles(apiKeyCtx("1", ""), &privpb.ListProfilesRequest{})
	require.NoError(t, err)

	// a project Admin deletes the profiles of its project only
	projectAdmin := testCtx(projectAdminUser, "1")
	_, err = svc.DeleteProfile(projectAdmin, &privpb.DeleteProfileRequest{ID: tca.peer.ID.String()})
	assert.EqualError(t, err, "forbidden: access denied")
	_, err = svc.DeleteProfile(projectAdmin, &privpb.DeleteProfileRequest{ID: siblingPeer.ID.String()})
	assert.EqualError(t, err, "not_found: profile not found")
	_, err = svc.DeleteProfile(viewer, &privpb.DeleteProfileRequest{ID: projectPeer.ID.String()})
	assert.EqualError(t, err, "forbidden: access denied")
	tca.cadb.EXPECT().DeleteProfile(gomock.Any(), uint64(1), projectPeer.ID.UInt64()).DoAndReturn(tca.rows.deleteProfile)
	_, err = svc.DeleteProfile(projectAdmin, &privpb.DeleteProfileRequest{ID: projectPeer.ID.String()})
	require.NoError(t, err)

	// a project Admin names its project, the scope the interceptor
	// authorizes; a profile outside the named project is not found
	projectPeer2 := tca.addProfile(testOrgID(), testProject.ID, peerProfileDef("prj2", testIssuerLabel, "1h"))
	_, err = svc.DeleteProfile(admin, &privpb.DeleteProfileRequest{ProjectID: "202", ID: projectPeer2.ID.String()})
	assert.EqualError(t, err, "not_found: profile not found", "a profile of another project")
	_, err = svc.DeleteProfile(admin, &privpb.DeleteProfileRequest{ProjectID: "201", ID: tca.peer.ID.String()})
	assert.EqualError(t, err, "not_found: profile not found", "an org-wide profile is not the project's")
	_, err = svc.DeleteProfile(admin, &privpb.DeleteProfileRequest{ProjectID: "301", ID: projectPeer2.ID.String()})
	assert.EqualError(t, err, "not_found: project not found")
	_, err = svc.DeleteProfile(projectAdmin, &privpb.DeleteProfileRequest{ProjectID: "202", ID: siblingPeer.ID.String()})
	assert.EqualError(t, err, "not_found: profile not found", "a project without a grant, which the interceptor refuses first")
	tca.cadb.EXPECT().DeleteProfile(gomock.Any(), uint64(1), projectPeer2.ID.UInt64()).DoAndReturn(tca.rows.deleteProfile)
	_, err = svc.DeleteProfile(projectAdmin, &privpb.DeleteProfileRequest{ProjectID: "201", ID: projectPeer2.ID.String()})
	require.NoError(t, err)
}

// the interceptor authorizes DeleteProfile at the project the request
// names (authctx.ProjectRequester), on the wfe and on the backend
var (
	_ authctx.ProjectRequester = (*pb.DeleteProfileRequest)(nil)
	_ authctx.ProjectRequester = (*privpb.DeleteProfileRequest)(nil)
)

func TestService_DeleteProfile_CheckAccess(t *testing.T) {
	t.Parallel()
	authorizer := newFakeAuthorizer()
	projectAdmin := testCtx(projectAdminUser, "1")

	err := authctx.CheckAccess(projectAdmin, authorizer, &privpb.DeleteProfileRequest{ID: "1"}, pb.CA_DeleteProfile_FullMethodName)
	assert.ErrorContains(t, err, "forbidden: ", "org scope, where a project Admin is a Viewer")
	err = authctx.CheckAccess(projectAdmin, authorizer, &privpb.DeleteProfileRequest{ProjectID: "201", ID: "1"}, pb.CA_DeleteProfile_FullMethodName)
	require.NoError(t, err)
	err = authctx.CheckAccess(projectAdmin, authorizer, &privpb.DeleteProfileRequest{ProjectID: "202", ID: "1"}, pb.CA_DeleteProfile_FullMethodName)
	assert.ErrorContains(t, err, "forbidden: ", "a project without a grant")
	err = authctx.CheckAccess(testCtx(projectViewerUser, "1"), authorizer, &privpb.DeleteProfileRequest{ProjectID: "201", ID: "1"}, pb.CA_DeleteProfile_FullMethodName)
	assert.ErrorContains(t, err, "forbidden: ", "a project Viewer")
	err = authctx.CheckAccess(testCtx(orgAdminUser, "1"), authorizer, &privpb.DeleteProfileRequest{ID: "1"}, pb.CA_DeleteProfile_FullMethodName)
	require.NoError(t, err, "an org-wide role at org scope")
}

func TestService_ListProfiles(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	ctx := testCtx("42", "1")

	_, err := svc.ListProfiles(ctx, nil)
	assert.EqualError(t, err, "bad_request: missing request")
	_, err = svc.ListProfiles(testCtx("42", ""), &privpb.ListProfilesRequest{})
	assert.EqualError(t, err, "forbidden: org not selected")
	_, err = svc.ListProfiles(ctx, &privpb.ListProfilesRequest{Cursor: "zzz"})
	assert.EqualError(t, err, "bad_request: invalid cursor")

	tca.cadb.EXPECT().ListProfiles(gomock.Any(), &query.ListProfilesRequest{
		OrgID:       1,
		IssuerLabel: testIssuerLabel,
		Limit:       xdb.DefaultPageSize,
	}).Return(&model.CertificateProfileResult{
		Rows:        []*model.CertificateProfile{tca.peer},
		HasNextPage: true,
		Cursor:      "next",
	}, nil)
	res, err := svc.ListProfiles(ctx, &privpb.ListProfilesRequest{IssuerLabel: testIssuerLabel})
	require.NoError(t, err)
	require.Len(t, res.Profiles, 1)
	assert.Equal(t, testProfile, res.Profiles[0].Label)
	assert.Equal(t, "168h", res.Profiles[0].Expiry)
	require.NotNil(t, res.NextPage)
	assert.Equal(t, "next", res.NextPage.Cursor)

	next := query.EncodeCursor(xdb.NewID(10))
	cursor, err := query.ParseCursor(next)
	require.NoError(t, err)
	tca.cadb.EXPECT().ListProfiles(gomock.Any(), &query.ListProfilesRequest{
		OrgID:     1,
		ProjectID: 201,
		Limit:     5,
		Cursor:    cursor,
	}).Return(&model.CertificateProfileResult{}, nil)
	res, err = svc.ListProfiles(ctx, &privpb.ListProfilesRequest{ProjectID: "201", Limit: 5, Cursor: next})
	require.NoError(t, err)
	assert.Empty(t, res.Profiles)

	operator := operatorCtx("2")
	_, err = svc.ListProfiles(operator, &privpb.ListProfilesRequest{ProjectID: "201"})
	assert.EqualError(t, err, "bad_request: org ID is required with a project ID")
	_, err = svc.ListProfiles(serviceCtx("trustyca-ra"), &privpb.ListProfilesRequest{})
	assert.EqualError(t, err, "bad_request: org ID is required")
	tca.cadb.EXPECT().ListProfiles(gomock.Any(), &query.ListProfilesRequest{
		AllOrgs: true,
		Limit:   5,
		Cursor:  cursor,
		Labels:  []string{"peer"},
	}).Return(&model.CertificateProfileResult{Rows: []*model.CertificateProfile{tca.peer}}, nil)
	res, err = svc.ListProfiles(operator, &privpb.ListProfilesRequest{
		Limit:  5,
		Cursor: next,
		Labels: []string{"peer"},
	})
	require.NoError(t, err)
	require.Len(t, res.Profiles, 1)
	assert.Equal(t, "1", res.Profiles[0].OrgID)

	// the profiles of a page of certificates, by ID and by label; the
	// identifiers are parsed and bounded
	tca.cadb.EXPECT().ListProfiles(gomock.Any(), &query.ListProfilesRequest{
		OrgID:  1,
		IDs:    []uint64{7},
		Labels: []string{"peer", "server"},
		Limit:  xdb.DefaultPageSize,
	}).Return(&model.CertificateProfileResult{Rows: []*model.CertificateProfile{tca.peer}}, nil)
	res, err = svc.ListProfiles(ctx, &privpb.ListProfilesRequest{IDs: []string{"7"}, Labels: []string{"peer", "server"}})
	require.NoError(t, err)
	require.Len(t, res.Profiles, 1)
	_, err = svc.ListProfiles(ctx, &privpb.ListProfilesRequest{IDs: []string{"x"}})
	assert.EqualError(t, err, "bad_request: invalid profile IDs: x")
	_, err = svc.ListProfiles(ctx, &privpb.ListProfilesRequest{Labels: make([]string, maxListKeys+1)})
	assert.EqualError(t, err, "bad_request: too many labels: at most 500")

	tca.cadb.EXPECT().ListProfiles(gomock.Any(), gomock.Any()).Return(nil, errors.New("db down"))
	_, err = svc.ListProfiles(ctx, &privpb.ListProfilesRequest{})
	assert.EqualError(t, err, "unexpected: failed to list profiles")
}

func TestOperatorProfileAudit(t *testing.T) {
	t.Parallel()
	tca := newTestCA(t, gomock.NewController(t))
	svc := tca.service()
	ctx := operatorCtx("2")
	id := tca.peer.ID
	_, err := svc.DeleteProfile(ctx, &privpb.DeleteProfileRequest{ID: id.String()})
	assert.EqualError(t, err, "bad_request: org ID is required")
	assert.Zero(t, tca.events.count(pb.EventType_ProfileDeleted))
	tca.orgsdb.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	tca.cadb.EXPECT().DeleteProfile(gomock.Any(), uint64(1), id.UInt64()).DoAndReturn(tca.rows.deleteProfile)
	_, err = svc.DeleteProfile(ctx, &privpb.DeleteProfileRequest{
		OrgID: "1",
		ID:    id.String(),
	})
	require.NoError(t, err)
	require.Equal(t, 1, tca.events.count(pb.EventType_ProfileDeleted))
	event := tca.events.last(pb.EventType_ProfileDeleted)
	assert.Equal(t, "1", event.OrgID.String())
	assert.Equal(t, id.UInt64(), event.ReferenceID.UInt64())
	assert.Equal(t, "operator@trustyca.io", event.Email.String())
}

func TestService_DeleteProfile(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	ctx := testCtx("42", "1")
	org2Peer := tca.addProfile(xdb.NewID(2), xdb.ID(0), peerProfileDef(testProfile, testIssuerLabel, "1h"))

	_, err := svc.DeleteProfile(ctx, nil)
	assert.EqualError(t, err, "bad_request: missing request")
	_, err = svc.DeleteProfile(ctx, &privpb.DeleteProfileRequest{})
	assert.EqualError(t, err, "bad_request: missing profile ID")
	_, err = svc.DeleteProfile(ctx, &privpb.DeleteProfileRequest{ID: "9999"})
	assert.EqualError(t, err, "not_found: profile not found")
	_, err = svc.DeleteProfile(ctx, &privpb.DeleteProfileRequest{ID: org2Peer.ID.String()})
	assert.EqualError(t, err, "not_found: profile not found", "a profile of another org")

	// the profile resolves until it is deleted
	_, err = tca.registry.Resolve(tca.ctx, &core.ResolveRequest{OrgID: testOrgID(), Profile: testProfile})
	require.NoError(t, err)
	tca.cadb.EXPECT().DeleteProfile(gomock.Any(), uint64(1), tca.peer.ID.UInt64()).DoAndReturn(tca.rows.deleteProfile)
	_, err = svc.DeleteProfile(ctx, &privpb.DeleteProfileRequest{ID: tca.peer.ID.String()})
	require.NoError(t, err)
	evt := tca.events.last(pb.EventType_ProfileDeleted)
	require.NotNil(t, evt)
	assert.Equal(t, tca.peer.ID.UInt64(), evt.ReferenceID.UInt64())
	assert.Contains(t, evt.Description.String(), `profile "peer" deleted`)
	_, err = tca.registry.Resolve(tca.ctx, &core.ResolveRequest{OrgID: testOrgID(), Profile: testProfile})
	assert.ErrorIs(t, err, core.ErrProfileNotFound, "the deleted profile left the registry at once")

	// a row that is gone by the time of the delete
	other := tca.addProfile(testOrgID(), xdb.ID(0), peerProfileDef("other", testIssuerLabel, "1h"))
	tca.cadb.EXPECT().DeleteProfile(gomock.Any(), uint64(1), other.ID.UInt64()).Return(int64(0), nil)
	_, err = svc.DeleteProfile(ctx, &privpb.DeleteProfileRequest{ID: other.ID.String()})
	assert.EqualError(t, err, "not_found: profile not found")
	tca.cadb.EXPECT().DeleteProfile(gomock.Any(), uint64(1), other.ID.UInt64()).Return(int64(0), errors.New("db down"))
	_, err = svc.DeleteProfile(ctx, &privpb.DeleteProfileRequest{ID: other.ID.String()})
	assert.EqualError(t, err, "unexpected: failed to delete profile")
}

// withCatalog gives the CA of the tests the profile catalog of a deployment
func (tca *testCA) withCatalog(t testing.TB, templates ...*pb.CertProfile) {
	t.Helper()
	catalog, err := core.NewCatalog(templates)
	require.NoError(t, err)
	tca.registry = NewTestRegistry(t, tca.cadb, tca.keys, core.Options{Catalog: catalog})
}

// serverTemplate is a template that names no issuer: its copy names one
func serverTemplate() *pb.CertProfile {
	return &pb.CertProfile{
		Label:             "server",
		Description:       "TLS server certificate",
		Expiry:            "2160h",
		Backdate:          "30m",
		Usages:            []string{"signing", "server auth"},
		AllowedExtensions: []string{"2.5.29.17"},
	}
}

func TestService_GetProfileTemplates(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	ctx := testCtx("42", "1")

	// a deployment without a catalog has no templates, not an error
	res, err := tca.service().GetProfileTemplates(ctx, &privpb.GetProfileTemplatesRequest{})
	require.NoError(t, err)
	assert.Empty(t, res.Templates)
	assert.NotNil(t, res.Templates)

	tca.withCatalog(t, serverTemplate(), ocspProfileDef("ocsp"))
	svc := tca.service()
	_, err = svc.GetProfileTemplates(ctx, nil)
	assert.EqualError(t, err, "bad_request: missing request")
	_, err = tca.noCA().GetProfileTemplates(ctx, &privpb.GetProfileTemplatesRequest{})
	assert.EqualError(t, err, "unavailable: CA is not configured")
	_, err = svc.GetProfileTemplates(testCtx("42", ""), &privpb.GetProfileTemplatesRequest{})
	assert.EqualError(t, err, "forbidden: org not selected")
	_, err = svc.GetProfileTemplates(ctx, &privpb.GetProfileTemplatesRequest{OrgID: "2"})
	assert.EqualError(t, err, "forbidden: org mismatch")

	_, err = svc.GetProfileTemplates(serviceCtx("trustyca-ra"), &privpb.GetProfileTemplatesRequest{})
	assert.EqualError(t, err, "bad_request: org ID is required")
	catalog, err := svc.GetProfileTemplates(operatorCtx("2"), &privpb.GetProfileTemplatesRequest{})
	require.NoError(t, err)
	require.Len(t, catalog.Templates, 2)

	// the templates in the order of their names, with nothing of a row
	res, err = svc.GetProfileTemplates(ctx, &privpb.GetProfileTemplatesRequest{})
	require.NoError(t, err)
	require.Len(t, res.Templates, 2)
	assert.True(t, proto.Equal(res, catalog))
	assert.True(t, proto.Equal(ocspProfileDef("ocsp"), res.Templates[0]), "%v", res.Templates[0])
	assert.True(t, proto.Equal(serverTemplate(), res.Templates[1]), "%v", res.Templates[1])
	// the answer is the caller's: the catalog is not changed through it
	res.Templates[1].Usages[0] = "changed"
	again, err := svc.GetProfileTemplates(ctx, &privpb.GetProfileTemplatesRequest{})
	require.NoError(t, err)
	assert.Equal(t, []string{"signing", "server auth"}, again.Templates[1].Usages)

	// a service caller names the org
	tca.orgsdb.EXPECT().GetOrg(gomock.Any(), uint64(2)).Return(&model.Org{ID: xdb.NewID(2), Status: pb.ItemStatus_Active}, nil)
	res, err = svc.GetProfileTemplates(serviceCtx("trustyca-admin"), &privpb.GetProfileTemplatesRequest{OrgID: "2"})
	require.NoError(t, err)
	assert.Len(t, res.Templates, 2)

	// every member of the org reads the catalog
	authorizer := newFakeAuthorizer()
	err = authctx.CheckAccess(testCtx(projectViewerUser, "1"), authorizer, &privpb.GetProfileTemplatesRequest{}, pb.CA_GetProfileTemplates_FullMethodName)
	require.NoError(t, err)
}

// TestService_RegisterProfile_Template covers the copy of a template of
// the profile catalog: the template with the fields the request sets,
// stored as a profile of the org that the catalog does not change
func TestService_RegisterProfile_Template(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	tca.withCatalog(t, serverTemplate(), ocspProfileDef("ocsp"))
	svc := tca.service()
	ctx := testCtx("42", "1")

	_, err := svc.RegisterProfile(ctx, &privpb.RegisterProfileRequest{Template: "nope"})
	assert.EqualError(t, err, "bad_request: profile template not found: nope")
	_, err = tca.noCA().RegisterProfile(ctx, &privpb.RegisterProfileRequest{Template: "server"})
	assert.EqualError(t, err, "unavailable: CA is not configured")
	// a template that names no issuer needs one from the request
	_, err = svc.RegisterProfile(ctx, &privpb.RegisterProfileRequest{Template: "server"})
	assert.EqualError(t, err, "bad_request: missing issuer label")
	_, err = svc.RegisterProfile(ctx, &privpb.RegisterProfileRequest{
		Template: "server",
		Profile:  &pb.CertProfile{IssuerLabel: testIssuerLabel, Expiry: "soon"},
	})
	assert.ErrorContains(t, err, "bad_request: ", "the copy is validated as any profile")
	_, err = svc.RegisterProfile(testCtx("42", ""), &privpb.RegisterProfileRequest{Template: "ocsp"})
	assert.EqualError(t, err, "forbidden: org not selected")

	// the copy without changes: named after the template, with its issuer
	storeProfile(tca, func(m *model.CertificateProfile) {
		assert.Equal(t, uint64(1), m.OrgID.UInt64())
		assert.Equal(t, uint64(0), m.ProjectID.UInt64())
		assert.Equal(t, "ocsp", m.Label)
		assert.Equal(t, model.AnyIssuerLabel, m.IssuerLabel)
	})
	res, err := svc.RegisterProfile(ctx, &privpb.RegisterProfileRequest{Template: " ocsp "})
	require.NoError(t, err)
	exp := ocspProfileDef("ocsp")
	exp.ID = res.ID
	exp.OrgID = "1"
	exp.Template = "ocsp"
	exp.Status = pb.ItemStatus_Active
	exp.CreatedAt = res.CreatedAt
	exp.UpdatedAt = res.UpdatedAt
	assert.True(t, proto.Equal(exp, res), "%v", res)
	evt := tca.events.last(pb.EventType_ProfileRegistered)
	require.NotNil(t, evt)
	assert.Equal(t, `profile "ocsp" registered for issuer "*" from template "ocsp"`, evt.Description.String())

	// the copy with the label, the issuer and the expiry of the request, in
	// a project; what a caller says of a row or of a template is not taken
	storeProfile(tca, func(m *model.CertificateProfile) {
		assert.Equal(t, uint64(201), m.ProjectID.UInt64())
		assert.Equal(t, "web", m.Label)
		assert.Equal(t, testIssuerLabel, m.IssuerLabel)
	})
	res, err = svc.RegisterProfile(ctx, &privpb.RegisterProfileRequest{
		ProjectID: "201",
		Template:  "server",
		Profile: &pb.CertProfile{
			ID:          "999",
			OrgID:       "2",
			Label:       "web",
			IssuerLabel: testIssuerLabel,
			Expiry:      "720h",
			Template:    "ocsp",
		},
	})
	require.NoError(t, err)
	assert.NotEqual(t, "999", res.ID)
	assert.Equal(t, "1", res.OrgID)
	assert.Equal(t, "201", res.ProjectID)
	assert.Equal(t, "web", res.Label)
	assert.Equal(t, testIssuerLabel, res.IssuerLabel)
	assert.Equal(t, "server", res.Template)
	assert.Equal(t, "720h", res.Expiry)
	assert.Equal(t, "30m", res.Backdate, "what the request does not set is the template's")
	assert.Equal(t, "TLS server certificate", res.Description)
	assert.Equal(t, []string{"signing", "server auth"}, res.Usages)
	assert.Equal(t, []string{"2.5.29.17"}, res.AllowedExtensions)
	evt = tca.events.last(pb.EventType_ProfileRegistered)
	require.NotNil(t, evt)
	assert.Equal(t, `profile "web" registered for issuer "L2_CA" from template "server"`, evt.Description.String())

	// the copy is a profile of the project: the issuer signs with it, and
	// the catalog signs nothing: a template that was not copied is not a
	// profile
	resolved, err := tca.registry.Resolve(tca.ctx, &core.ResolveRequest{OrgID: testOrgID(), ProjectID: testProject.ID, Profile: "web"})
	require.NoError(t, err)
	assert.Equal(t, res.ID, resolved.ProfileRow.ID.String())
	_, err = tca.registry.Resolve(tca.ctx, &core.ResolveRequest{OrgID: testOrgID(), ProjectID: testProject.ID, Profile: "server"})
	assert.ErrorIs(t, err, core.ErrProfileNotFound)

	// a change of the catalog does not touch the copy
	changed := serverTemplate()
	changed.Expiry = "1h"
	changed.Usages = []string{"signing"}
	tca.withCatalog(t, changed)
	got, err := tca.service().GetProfile(ctx, &privpb.GetProfileRequest{ID: res.ID})
	require.NoError(t, err)
	assert.Equal(t, "720h", got.Expiry)
	assert.Equal(t, []string{"signing", "server auth"}, got.Usages)
	assert.Equal(t, "server", got.Template)

	// a profile registered whole names no template, whatever it says
	storeProfile(tca, nil)
	def := peerProfileDef("whole", testIssuerLabel, "24h")
	def.Template = "server"
	res, err = svc.RegisterProfile(ctx, &privpb.RegisterProfileRequest{Profile: def})
	require.NoError(t, err)
	assert.Empty(t, res.Template)
	evt = tca.events.last(pb.EventType_ProfileRegistered)
	require.NotNil(t, evt)
	assert.Equal(t, `profile "whole" registered for issuer "L2_CA"`, evt.Description.String())
}
