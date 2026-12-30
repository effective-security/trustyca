package orgs

import (
	"bytes"
	"context"
	"database/sql"
	"net/http"
	"strings"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
	"google.golang.org/protobuf/types/known/emptypb"
)

func TestService_GetUserOrgs(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	db := mocktrustycadb.NewMockOrgsDb(ctrl)
	svc := Service{db: db, authorizer: newFakeAuthorizer()}

	// user 42: Admin in org 1, project-only in org 2
	rows := model.MembershipInfoSlice{
		{ID: xdb.NewID(10), OrgID: xdb.NewID(1), OrgAlias: "a1", OrgName: "Org 1", UserID: xdb.NewID(42), Role: pb.Role_Admin},
		{ID: xdb.NewID(11), OrgID: xdb.NewID(1), ProjectID: xdb.NewID(201), UserID: xdb.NewID(42), Role: pb.Role_Viewer},
		{ID: xdb.NewID(12), OrgID: xdb.NewID(2), OrgAlias: "a2", OrgName: "Org 2", ProjectID: xdb.NewID(301), UserID: xdb.NewID(42), Role: pb.Role_Admin},
	}
	db.EXPECT().GetUserMemberships(gomock.Any(), uint64(42)).Return(rows, nil)

	res, err := svc.GetUserOrgs(testCtx("42", ""), &emptypb.Empty{})
	require.NoError(t, err)
	require.Len(t, res.Orgs, 2)
	assert.Equal(t, "1", res.Orgs[0].OrgID)
	assert.Equal(t, "Org 1", res.Orgs[0].OrgName)
	assert.Equal(t, pb.Role_Admin, res.Orgs[0].Role)
	assert.Equal(t, pb.RoleSource_Direct, res.Orgs[0].RoleSource)
	assert.Equal(t, pb.Role_Admin, res.Orgs[0].ExplicitRole)
	assert.Equal(t, "2", res.Orgs[1].OrgID)
	assert.Equal(t, pb.Role_Viewer, res.Orgs[1].Role, "derived Viewer from project grant")
	assert.Equal(t, pb.RoleSource_Project, res.Orgs[1].RoleSource)
	assert.Equal(t, pb.Role_None, res.Orgs[1].ExplicitRole)

	_, err = svc.GetUserOrgs(testCtx("", ""), &emptypb.Empty{})
	assert.EqualError(t, err, "unauthorized: user is required")

	db.EXPECT().GetUserMemberships(gomock.Any(), uint64(42)).Return(nil, errors.New("db failed"))
	_, err = svc.GetUserOrgs(testCtx("42", ""), &emptypb.Empty{})
	assert.EqualError(t, err, "unexpected: failed to get memberships")
}

func TestService_GetUserMemberships(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	db := mocktrustycadb.NewMockOrgsDb(ctrl)
	svc := Service{db: db, authorizer: newFakeAuthorizer()}

	rows := model.MembershipInfoSlice{
		{ID: xdb.NewID(11), OrgID: xdb.NewID(1), OrgName: "Test Org", ProjectID: xdb.NewID(201), ProjectAlias: "test", UserID: xdb.NewID(42), Role: pb.Role_Admin},
	}
	db.EXPECT().ListMemberships(gomock.Any(), &query.ListMembershipsRequest{OrgID: 1, UserID: 42, OrgStatus: pb.ItemStatus_Active}).Return(rows, nil)

	res, err := svc.GetUserMemberships(testCtx("42", "1"), &emptypb.Empty{})
	require.NoError(t, err)
	require.NotNil(t, res.Org)
	assert.Equal(t, pb.Role_Viewer, res.Org.Role)
	assert.Equal(t, pb.RoleSource_Project, res.Org.RoleSource)
	assert.Equal(t, "Test Org", res.Org.OrgName)
	require.Len(t, res.Memberships, 1)
	assert.Equal(t, pb.Scope_Project, res.Memberships[0].Scope)
	assert.Equal(t, "test", res.Memberships[0].ProjectAlias)

	_, err = svc.GetUserMemberships(testCtx("42", ""), &emptypb.Empty{})
	assert.EqualError(t, err, "forbidden: org not selected")

	db.EXPECT().ListMemberships(gomock.Any(), gomock.Any()).Return(nil, errors.New("db failed"))
	_, err = svc.GetUserMemberships(testCtx("42", "1"), &emptypb.Empty{})
	assert.EqualError(t, err, "unexpected: failed to get memberships")
}

func TestService_GetMembers(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	db := mocktrustycadb.NewMockOrgsDb(ctrl)
	// 42: org Admin; 7: Admin in project 201 only
	svc := Service{db: db, authorizer: newFakeAuthorizer(orgGrant(42, pb.Role_Admin), projectGrant(7, 201, pb.Role_Admin))}
	admin := testCtx("42", "1")
	projectAdmin := testCtx("7", "1")

	memberships := model.MembershipInfoSlice{orgGrant(42, pb.Role_Admin)}
	invites := model.InviteSlice{
		{ID: xdb.NewID(20), OrgID: xdb.NewID(1), InviterID: xdb.NewID(42), Email: "invitee@example.com", Role: pb.Role_User},
		{ID: xdb.NewID(21), OrgID: xdb.NewID(1), ProjectID: xdb.NewID(201), InviterID: xdb.NewID(42), Email: "p@example.com", Role: pb.Role_User},
	}

	// org-wide listing, all scopes
	db.EXPECT().ListMemberships(gomock.Any(), &query.ListMembershipsRequest{OrgID: 1}).Return(memberships, nil)
	db.EXPECT().GetOrgInvites(gomock.Any(), uint64(1)).Return(invites, nil)
	res, err := svc.GetMembers(admin, &pb.GetMembersRequest{})
	require.NoError(t, err)
	require.Len(t, res.Memberships, 1)
	require.Len(t, res.Invites, 2)

	// org scope only filters invites
	db.EXPECT().ListMemberships(gomock.Any(), &query.ListMembershipsRequest{OrgID: 1, Scope: pb.Scope_Org}).Return(memberships, nil)
	db.EXPECT().GetOrgInvites(gomock.Any(), uint64(1)).Return(invites, nil)
	res, err = svc.GetMembers(admin, &pb.GetMembersRequest{Scope: pb.Scope_Org})
	require.NoError(t, err)
	require.Len(t, res.Invites, 1)
	assert.Equal(t, "invitee@example.com", res.Invites[0].Email)

	// project listing by a project Admin
	db.EXPECT().ListMemberships(gomock.Any(), &query.ListMembershipsRequest{OrgID: 1, ProjectID: 201}).Return(model.MembershipInfoSlice{projectGrant(7, 201, pb.Role_Admin)}, nil)
	db.EXPECT().GetOrgInvites(gomock.Any(), uint64(1)).Return(invites, nil)
	res, err = svc.GetMembers(projectAdmin, &pb.GetMembersRequest{ProjectID: "201"})
	require.NoError(t, err)
	require.Len(t, res.Memberships, 1)
	require.Len(t, res.Invites, 1)
	assert.Equal(t, "201", res.Invites[0].ProjectID)

	_, err = svc.GetMembers(testCtx("42", ""), &pb.GetMembersRequest{})
	assert.EqualError(t, err, "forbidden: org not selected")
	_, err = svc.GetMembers(admin, &pb.GetMembersRequest{ProjectID: "bad"})
	assert.EqualError(t, err, "bad_request: invalid project ID")

	db.EXPECT().ListMemberships(gomock.Any(), gomock.Any()).Return(nil, errors.New("db failed"))
	_, err = svc.GetMembers(admin, &pb.GetMembersRequest{})
	assert.EqualError(t, err, "unexpected: request failed")

	db.EXPECT().ListMemberships(gomock.Any(), gomock.Any()).Return(memberships, nil)
	db.EXPECT().GetOrgInvites(gomock.Any(), uint64(1)).Return(nil, errors.New("db failed"))
	_, err = svc.GetMembers(admin, &pb.GetMembersRequest{})
	assert.EqualError(t, err, "unexpected: request failed")
}

func TestService_AddMember(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	db := mocktrustycadb.NewMockOrgsDb(ctrl)
	events := recordEvents(db)
	// 42: Owner; 43: Admin; 7: project 201 Admin only; 8: org User
	az := newFakeAuthorizer(
		orgGrant(42, pb.Role_Owner),
		orgGrant(43, pb.Role_Admin),
		projectGrant(7, 201, pb.Role_Admin),
		orgGrant(8, pb.Role_User),
	)
	// the auth services of two listeners of the process
	auth, auth2 := &fakeAuth{}, &fakeAuth{}
	svc := Service{db: db, authorizer: az, server: newFakeServer(t, auth, auth2)}
	owner := testCtx("42", "1")
	admin := testCtx("43", "1")
	projectAdmin := testCtx("7", "1")
	user := testCtx("8", "1")

	target := &model.User{ID: xdb.NewID(7), Email: "user@example.com", Name: "User Name"}
	newMember := &model.Membership{ID: xdb.NewID(10), OrgID: xdb.NewID(1), UserID: target.ID, Role: pb.Role_Admin, CreatedAt: xdb.ParseTime("2020-01-01")}

	// validation
	_, err := svc.AddMember(testCtx("42", ""), &pb.AddMemberRequest{Email: "a@b.c", Role: pb.Role_User})
	assert.EqualError(t, err, "forbidden: org not selected")
	_, err = svc.AddMember(owner, &pb.AddMemberRequest{Role: pb.Role_User})
	assert.EqualError(t, err, "bad_request: email is required")
	_, err = svc.AddMember(owner, &pb.AddMemberRequest{Email: "a@b.c"})
	assert.EqualError(t, err, "bad_request: role is required")
	_, err = svc.AddMember(owner, &pb.AddMemberRequest{Email: "a@b.c", Role: pb.Role_User, ProjectID: "bad"})
	assert.EqualError(t, err, "bad_request: invalid project ID")

	// grantability
	_, err = svc.AddMember(admin, &pb.AddMemberRequest{Email: "a@b.c", Role: pb.Role_Owner})
	assert.EqualError(t, err, "forbidden: not allowed to grant role Owner org-wide")
	_, err = svc.AddMember(user, &pb.AddMemberRequest{Email: "a@b.c", Role: pb.Role_Viewer})
	assert.EqualError(t, err, "forbidden: not allowed to grant role Viewer org-wide")
	_, err = svc.AddMember(projectAdmin, &pb.AddMemberRequest{Email: "a@b.c", Role: pb.Role_Viewer})
	assert.EqualError(t, err, "forbidden: not allowed to grant role Viewer org-wide", "project Admin cannot grant org-wide")
	_, err = svc.AddMember(projectAdmin, &pb.AddMemberRequest{Email: "a@b.c", Role: pb.Role_Viewer, ProjectID: "202"})
	assert.EqualError(t, err, "forbidden: not allowed to grant role Viewer in the project", "no grant in project 202")
	_, err = svc.AddMember(owner, &pb.AddMemberRequest{Email: "a@b.c", Role: pb.Role_Owner, ProjectID: "201"})
	assert.EqualError(t, err, "forbidden: not allowed to grant role Owner in the project", "Owner is not a project role")

	// org checks
	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(nil, notFoundErr("org", 1))
	_, err = svc.AddMember(owner, &pb.AddMemberRequest{Email: "user@example.com", Role: pb.Role_Admin})
	assert.EqualError(t, err, "not_found: unable to find org")

	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(&model.Org{ID: xdb.NewID(1), Status: pb.ItemStatus_Inactive}, nil)
	_, err = svc.AddMember(owner, &pb.AddMemberRequest{Email: "user@example.com", Role: pb.Role_Admin})
	assert.EqualError(t, err, "conflict: org is deleted")

	// project of another org
	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	_, err = svc.AddMember(owner, &pb.AddMemberRequest{Email: "user@example.com", Role: pb.Role_Admin, ProjectID: "301"})
	assert.EqualError(t, err, "not_found: project not found")

	// existing grant with the same role is returned as is
	existing := model.MembershipInfoSlice{{ID: xdb.NewID(11), OrgID: xdb.NewID(1), UserID: target.ID, Email: target.Email, Role: pb.Role_Admin}}
	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	db.EXPECT().GetUserByEmail(gomock.Any(), "user@example.com").Return(target, nil)
	db.EXPECT().ListMemberships(gomock.Any(), &query.ListMembershipsRequest{OrgID: 1, UserID: 7}).Return(existing, nil)
	res, err := svc.AddMember(owner, &pb.AddMemberRequest{Email: "  User@Example.com ", Role: pb.Role_Admin})
	require.NoError(t, err)
	assert.Equal(t, "11", res.Membership.ID)
	events.requireNone(t)

	// existing grant with another role conflicts
	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	db.EXPECT().GetUserByEmail(gomock.Any(), "user@example.com").Return(target, nil)
	db.EXPECT().ListMemberships(gomock.Any(), gomock.Any()).Return(existing, nil)
	_, err = svc.AddMember(owner, &pb.AddMemberRequest{Email: "user@example.com", Role: pb.Role_User})
	assert.EqualError(t, err, "conflict: user already member")

	// a project grant is added next to an existing org-wide grant
	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	db.EXPECT().GetUserByEmail(gomock.Any(), "user@example.com").Return(target, nil)
	db.EXPECT().ListMemberships(gomock.Any(), gomock.Any()).Return(existing, nil)
	db.EXPECT().AddMember(gomock.Any(), gomock.Any()).DoAndReturn(func(_ any, m *model.Membership) (*model.Membership, error) {
		assert.Equal(t, uint64(201), m.ProjectID.UInt64())
		assert.Equal(t, pb.Role_Security, m.Role)
		return &model.Membership{ID: xdb.NewID(12), OrgID: xdb.NewID(1), ProjectID: xdb.NewID(201), UserID: target.ID, Role: pb.Role_Security}, nil
	})
	res, err = svc.AddMember(projectAdmin, &pb.AddMemberRequest{Email: "user@example.com", Role: pb.Role_Security, ProjectID: "201"})
	require.NoError(t, err)
	assert.Equal(t, "12", res.Membership.ID)
	assert.Equal(t, pb.Scope_Project, res.Membership.Scope)
	assert.Equal(t, "test", res.Membership.ProjectAlias)
	assert.Equal(t, "Test Org", res.Membership.OrgName)
	assert.Contains(t, az.invalidated, "user:7")
	// the auth services forget a refusal of the address of the user, who
	// may have signed up on another instance; a grant that was there, or
	// that was refused, tells them nothing
	assert.Equal(t, []string{"user@example.com"}, auth.admitted)
	assert.Equal(t, auth.admitted, auth2.admitted)
	events.requireEvent(t, wantEvent{
		Type:        pb.EventType_ProjectMemberAdded,
		OrgID:       1,
		ProjectID:   201,
		ReferenceID: 7,
		Title:       "Member added",
		Description: "user@example.com added as Security",
	})

	// org-wide grant by an Admin
	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	db.EXPECT().GetUserByEmail(gomock.Any(), "user@example.com").Return(target, nil)
	db.EXPECT().ListMemberships(gomock.Any(), gomock.Any()).Return(nil, nil)
	db.EXPECT().AddMember(gomock.Any(), gomock.Any()).Return(newMember, nil)
	res, err = svc.AddMember(admin, &pb.AddMemberRequest{Email: "user@example.com", Role: pb.Role_Admin})
	require.NoError(t, err)
	assert.Equal(t, "10", res.Membership.ID)
	assert.Equal(t, pb.Scope_Org, res.Membership.Scope)
	assert.Equal(t, "user@example.com", res.Membership.Email)
	events.requireEvent(t, wantEvent{
		Type:        pb.EventType_OrgMemberAdded,
		OrgID:       1,
		ReferenceID: 7,
		Title:       "Member added",
		Description: "user@example.com added as Admin",
	})

	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	db.EXPECT().GetUserByEmail(gomock.Any(), "user@example.com").Return(target, nil)
	db.EXPECT().ListMemberships(gomock.Any(), gomock.Any()).Return(nil, errors.New("db failed"))
	_, err = svc.AddMember(owner, &pb.AddMemberRequest{Email: "user@example.com", Role: pb.Role_Admin})
	assert.EqualError(t, err, "unexpected: request failed")

	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	db.EXPECT().GetUserByEmail(gomock.Any(), "user@example.com").Return(target, nil)
	db.EXPECT().ListMemberships(gomock.Any(), gomock.Any()).Return(nil, nil)
	db.EXPECT().AddMember(gomock.Any(), gomock.Any()).Return(nil, errors.New("db failed"))
	_, err = svc.AddMember(owner, &pb.AddMemberRequest{Email: "user@example.com", Role: pb.Role_Admin})
	assert.EqualError(t, err, "unexpected: request failed")
	events.requireNone(t)
	// the two grants that were added, not the ones that failed
	assert.Equal(t, []string{"user@example.com", "user@example.com"}, auth.admitted)
	assert.Equal(t, auth.admitted, auth2.admitted)
	auth.admitted, auth2.admitted = nil, nil

	// unknown user gets an invite at the requested scope
	invite := &model.Invite{ID: xdb.NewID(20), OrgID: xdb.NewID(1), ProjectID: xdb.NewID(201), InviterID: xdb.NewID(7), Email: "new@example.com", Role: pb.Role_User}
	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	db.EXPECT().GetUserByEmail(gomock.Any(), "new@example.com").Return(nil, sql.ErrNoRows)
	db.EXPECT().GetInviteByOrgAndEmail(gomock.Any(), uint64(1), uint64(201), "new@example.com").Return(nil, notFoundErr("invite", 1))
	db.EXPECT().CreateInvite(gomock.Any(), gomock.Any()).DoAndReturn(func(_ any, inv *model.Invite) (*model.Invite, error) {
		assert.Equal(t, uint64(201), inv.ProjectID.UInt64())
		assert.Equal(t, uint64(7), inv.InviterID.UInt64())
		return invite, nil
	})
	res, err = svc.AddMember(projectAdmin, &pb.AddMemberRequest{Email: "new@example.com", Role: pb.Role_User, ProjectID: "201"})
	require.NoError(t, err)
	require.NotNil(t, res.Invite)
	assert.Equal(t, "20", res.Invite.ID)
	assert.Equal(t, pb.Scope_Project, res.Invite.Scope)
	assert.Nil(t, res.Membership)
	events.requireEvent(t, wantEvent{
		Type:        pb.EventType_ProjectMemberInvited,
		OrgID:       1,
		ProjectID:   201,
		ReferenceID: 20,
		Title:       "Member invited",
		Description: "new@example.com invited as User",
	})
	// each auth service forgets that it refused the address
	assert.Equal(t, []string{"new@example.com"}, auth.admitted)
	assert.Equal(t, auth.admitted, auth2.admitted)

	// an org-wide invite
	orgInvite := &model.Invite{ID: xdb.NewID(21), OrgID: xdb.NewID(1), InviterID: xdb.NewID(42), Email: "new@example.com", Role: pb.Role_Viewer}
	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	db.EXPECT().GetUserByEmail(gomock.Any(), "new@example.com").Return(nil, sql.ErrNoRows)
	db.EXPECT().GetInviteByOrgAndEmail(gomock.Any(), uint64(1), uint64(0), "new@example.com").Return(nil, notFoundErr("invite", 1))
	db.EXPECT().CreateInvite(gomock.Any(), gomock.Any()).Return(orgInvite, nil)
	res, err = svc.AddMember(owner, &pb.AddMemberRequest{Email: " New@Example.com ", Role: pb.Role_Viewer})
	require.NoError(t, err)
	require.NotNil(t, res.Invite)
	assert.Equal(t, pb.Scope_Org, res.Invite.Scope)
	// under the address of the invitation, not as the inviter typed it
	assert.Equal(t, []string{"new@example.com", "new@example.com"}, auth.admitted)
	events.requireEvent(t, wantEvent{
		Type:        pb.EventType_OrgMemberInvited,
		OrgID:       1,
		ReferenceID: 21,
		Title:       "Member invited",
		Description: "new@example.com invited as Viewer",
	})

	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	db.EXPECT().GetUserByEmail(gomock.Any(), "new@example.com").Return(nil, xdb.CheckNotFoundError(sql.ErrNoRows, "user", "new@example.com"))
	db.EXPECT().GetInviteByOrgAndEmail(gomock.Any(), uint64(1), uint64(0), "new@example.com").Return(nil, notFoundErr("invite", 1))
	db.EXPECT().CreateInvite(gomock.Any(), gomock.Any()).Return(nil, errors.New("db failed"))
	_, err = svc.AddMember(owner, &pb.AddMemberRequest{Email: "new@example.com", Role: pb.Role_User})
	assert.EqualError(t, err, "unexpected: request failed")
	events.requireNone(t)
	// an invitation that was not created admits nothing
	assert.Len(t, auth.admitted, 2)

	assert.Equal(t, auth.admitted, auth2.admitted)

	// a process without an auth service creates the invitation all the same
	for _, server := range []*fakeServer{
		newFakeServer(t),
		newFakeServer(t, &fakeOtherService{}),
	} {
		svc.server = server
		db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
		db.EXPECT().GetUserByEmail(gomock.Any(), "new@example.com").Return(nil, sql.ErrNoRows)
		db.EXPECT().GetInviteByOrgAndEmail(gomock.Any(), uint64(1), uint64(0), "new@example.com").Return(nil, notFoundErr("invite", 1))
		db.EXPECT().CreateInvite(gomock.Any(), gomock.Any()).Return(orgInvite, nil)
		res, err = svc.AddMember(owner, &pb.AddMemberRequest{Email: "new@example.com", Role: pb.Role_Viewer})
		require.NoError(t, err)
		require.NotNil(t, res.Invite)
	}
	assert.Len(t, auth.admitted, 2)
}

// TestService_AddMember_ScopeDeleted invites an address to an org or a
// project that is deleted between the read of its status and the creation of
// the invitation, which the DB then refuses: the answer is the one of a scope
// that was deleted before, nothing is admitted and there is no event
func TestService_AddMember_ScopeDeleted(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	db := mocktrustycadb.NewMockOrgsDb(ctrl)
	events := recordEvents(db)
	az := newFakeAuthorizer(orgGrant(42, pb.Role_Owner))
	auth := &fakeAuth{}
	svc := Service{db: db, authorizer: az, server: newFakeServer(t, auth)}
	owner := testCtx("42", "1")
	deleted := *testOrg
	deleted.Status = pb.ItemStatus_Inactive
	// gone is the refusal of the DB for the scope of an invitation
	gone := func(table string, id uint64) func(any, *model.Invite) (*model.Invite, error) {
		return func(_ any, inv *model.Invite) (*model.Invite, error) {
			assert.Equal(t, "new@example.com", inv.Email)
			return nil, xdb.NewErrorNotFound(sql.ErrNoRows, table, id)
		}
	}

	tcs := []struct {
		name      string
		projectID string
		refusal   func(any, *model.Invite) (*model.Invite, error)
		org       *model.Org
		exp       string
	}{
		{
			name:    "org",
			refusal: gone("org", 1),
			org:     &deleted,
			exp:     "conflict: org is deleted",
		},
		{
			name:      "org_of_project",
			projectID: "201",
			refusal:   gone("org", 1),
			org:       &deleted,
			exp:       "conflict: org is deleted",
		},
		{
			name:      "project",
			projectID: "201",
			refusal:   gone("project", 201),
			org:       testOrg,
			exp:       "not_found: project not found",
		},
	}
	for _, tc := range tcs {
		// the org is Active when the request reads it, and is read again
		// after the refusal
		db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
		db.EXPECT().GetUserByEmail(gomock.Any(), "new@example.com").Return(nil, sql.ErrNoRows)
		db.EXPECT().GetInviteByOrgAndEmail(gomock.Any(), uint64(1), gomock.Any(), "new@example.com").Return(nil, notFoundErr("invite", 1))
		db.EXPECT().CreateInvite(gomock.Any(), gomock.Any()).DoAndReturn(tc.refusal)
		db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(tc.org, nil)
		_, err := svc.AddMember(owner, &pb.AddMemberRequest{
			Email:     "new@example.com",
			Role:      pb.Role_User,
			ProjectID: tc.projectID,
		})
		assert.EqualError(t, err, tc.exp, tc.name)
	}
	events.requireNone(t)
	assert.Empty(t, auth.admitted)
}

// TestService_AddMember_UserReadFailed fails the read of the user: the
// request fails, and nobody is invited. The mock refuses the calls that
// would create an invitation or a grant.
func TestService_AddMember_UserReadFailed(t *testing.T) {
	t.Parallel()

	tcs := []struct {
		name       string
		projectID  string
		err        error
		httpStatus int
		code       string
		grpcCode   codes.Code
	}{
		{
			name:       "org",
			err:        errors.New("connection failed"),
			httpStatus: http.StatusInternalServerError,
			code:       httperror.CodeUnexpected,
			grpcCode:   codes.Internal,
		},
		{
			name:       "project",
			projectID:  "201",
			err:        errors.New("connection failed"),
			httpStatus: http.StatusInternalServerError,
			code:       httperror.CodeUnexpected,
			grpcCode:   codes.Internal,
		},
		{
			name:       "deadline",
			err:        errors.WithMessage(context.DeadlineExceeded, "query"),
			httpStatus: http.StatusRequestTimeout,
			code:       httperror.CodeTimeout,
			grpcCode:   codes.DeadlineExceeded,
		},
	}
	for _, tc := range tcs {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()

			db := mocktrustycadb.NewMockOrgsDb(gomock.NewController(t))
			events := recordEvents(db)
			az := newFakeAuthorizer(orgGrant(42, pb.Role_Owner))
			auth := &fakeAuth{}
			svc := Service{db: db, authorizer: az, server: newFakeServer(t, auth)}

			db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(&model.Org{ID: xdb.NewID(1), Status: pb.ItemStatus_Active}, nil)
			db.EXPECT().GetUserByEmail(gomock.Any(), "user@example.com").Return(nil, tc.err)

			res, err := svc.AddMember(testCtx("42", "1"), &pb.AddMemberRequest{
				Email:     " User@Example.com ",
				Role:      pb.Role_User,
				ProjectID: tc.projectID,
			})
			assert.Nil(t, res)
			var herr *httperror.Error
			require.ErrorAs(t, err, &herr)
			assert.Equal(t, tc.httpStatus, herr.HTTPStatus)
			assert.Equal(t, tc.code, herr.Code)
			assert.Equal(t, "request failed", herr.Message)
			assert.Equal(t, tc.grpcCode, status.Code(err))
			// the server logs the cause, which the caller does not see
			require.ErrorIs(t, herr.Cause(), tc.err)

			events.requireNone(t)
			assert.Empty(t, az.invalidated)
			assert.Empty(t, auth.admitted)
		})
	}
}

func TestService_ChangeMemberRole(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	db := mocktrustycadb.NewMockOrgsDb(ctrl)
	events := recordEvents(db)
	az := newFakeAuthorizer(orgGrant(42, pb.Role_Owner), orgGrant(43, pb.Role_Admin), projectGrant(7, 201, pb.Role_Admin))
	svc := Service{db: db, authorizer: az}
	owner := testCtx("42", "1")
	admin := testCtx("43", "1")
	projectAdmin := testCtx("7", "1")

	target := &model.User{ID: xdb.NewID(9), Email: "user@example.com", Name: "User Name"}
	adminMember := &model.MembershipInfo{ID: xdb.NewID(10), OrgID: xdb.NewID(1), UserID: target.ID, Email: target.Email, Role: pb.Role_Admin}
	ownerMember := &model.MembershipInfo{ID: xdb.NewID(11), OrgID: xdb.NewID(1), UserID: xdb.NewID(42), Email: "owner@example.com", Role: pb.Role_Owner}
	orgScope := &query.ListMembershipsRequest{OrgID: 1, Scope: pb.Scope_Org}

	_, err := svc.ChangeMemberRole(testCtx("42", ""), &pb.ChangeMemberRoleRequest{UserID: "9", Role: pb.Role_User})
	assert.EqualError(t, err, "forbidden: org not selected")
	_, err = svc.ChangeMemberRole(owner, &pb.ChangeMemberRoleRequest{UserID: "9"})
	assert.EqualError(t, err, "bad_request: role is required")
	_, err = svc.ChangeMemberRole(admin, &pb.ChangeMemberRoleRequest{UserID: "9", Role: pb.Role_Owner})
	assert.EqualError(t, err, "forbidden: not allowed to grant role Owner org-wide")

	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(nil, errors.New("db failed"))
	_, err = svc.ChangeMemberRole(owner, &pb.ChangeMemberRoleRequest{UserID: "9", Role: pb.Role_User})
	assert.EqualError(t, err, "unexpected: request failed")

	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{adminMember}, nil)
	_, err = svc.ChangeMemberRole(owner, &pb.ChangeMemberRoleRequest{UserID: "bad", Role: pb.Role_User})
	assert.EqualError(t, err, "bad_request: invalid user ID")

	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{adminMember}, nil)
	_, err = svc.ChangeMemberRole(owner, &pb.ChangeMemberRoleRequest{Role: pb.Role_User})
	assert.EqualError(t, err, "bad_request: user ID or email is required")

	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{adminMember}, nil)
	_, err = svc.ChangeMemberRole(owner, &pb.ChangeMemberRoleRequest{UserID: "99", Role: pb.Role_User})
	assert.EqualError(t, err, "not_found: unable to find member")

	// an Admin cannot demote an Owner: revoking requires granting the current role
	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{ownerMember}, nil)
	_, err = svc.ChangeMemberRole(admin, &pb.ChangeMemberRoleRequest{UserID: "42", Role: pb.Role_Admin})
	assert.EqualError(t, err, "forbidden: not allowed to grant role Owner org-wide")

	// the last Owner cannot be demoted
	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{ownerMember}, nil)
	db.EXPECT().ListMemberships(gomock.Any(), &query.ListMembershipsRequest{OrgID: 1, Scope: pb.Scope_Org, Role: pb.Role_Owner}).Return(model.MembershipInfoSlice{ownerMember}, nil)
	_, err = svc.ChangeMemberRole(owner, &pb.ChangeMemberRoleRequest{UserID: "42", Role: pb.Role_Admin})
	assert.EqualError(t, err, "conflict: the org must keep at least one owner")

	// same role is a no-op
	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{adminMember}, nil)
	res, err := svc.ChangeMemberRole(owner, &pb.ChangeMemberRoleRequest{Email: "User@example.com", Role: pb.Role_Admin})
	require.NoError(t, err)
	assert.Equal(t, "10", res.ID)
	events.requireNone(t)

	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{adminMember}, nil)
	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(nil, notFoundErr("org", 1))
	_, err = svc.ChangeMemberRole(owner, &pb.ChangeMemberRoleRequest{UserID: "9", Role: pb.Role_User})
	assert.EqualError(t, err, "not_found: unable to find org")

	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{adminMember}, nil)
	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	db.EXPECT().GetUser(gomock.Any(), uint64(9)).Return(nil, notFoundErr("user", 9))
	_, err = svc.ChangeMemberRole(owner, &pb.ChangeMemberRoleRequest{UserID: "9", Role: pb.Role_User})
	assert.EqualError(t, err, "not_found: unable to find user")

	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{adminMember}, nil)
	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	db.EXPECT().GetUser(gomock.Any(), uint64(9)).Return(target, nil)
	db.EXPECT().UpdateMemberRole(gomock.Any(), &query.UpdateMemberRoleRequest{OrgID: 1, UserID: 9, Role: pb.Role_User}).Return(nil, errors.New("db failed"))
	_, err = svc.ChangeMemberRole(owner, &pb.ChangeMemberRoleRequest{UserID: "9", Role: pb.Role_User})
	assert.EqualError(t, err, "unexpected: request failed")
	events.requireNone(t)

	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{adminMember}, nil)
	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	db.EXPECT().GetUser(gomock.Any(), uint64(9)).Return(target, nil)
	db.EXPECT().UpdateMemberRole(gomock.Any(), &query.UpdateMemberRoleRequest{OrgID: 1, UserID: 9, Role: pb.Role_User}).Return(&model.Membership{
		ID: adminMember.ID, OrgID: xdb.NewID(1), UserID: target.ID, Role: pb.Role_User,
	}, nil)
	res, err = svc.ChangeMemberRole(admin, &pb.ChangeMemberRoleRequest{UserID: "9", Role: pb.Role_User})
	require.NoError(t, err)
	assert.Equal(t, pb.Role_User, res.Role)
	assert.Equal(t, "Test Org", res.OrgName)
	assert.Contains(t, az.invalidated, "user:9")
	events.requireEvent(t, wantEvent{
		Type:        pb.EventType_OrgMemberRoleChanged,
		OrgID:       1,
		ReferenceID: 9,
		Title:       "Member role changed",
		Description: "role of user@example.com changed from Admin to User",
	})

	// project scope by a project Admin
	projectScope := &query.ListMembershipsRequest{OrgID: 1, ProjectID: 201, Scope: pb.Scope_Project}
	projectMember := &model.MembershipInfo{ID: xdb.NewID(12), OrgID: xdb.NewID(1), ProjectID: xdb.NewID(201), UserID: target.ID, Email: target.Email, Role: pb.Role_Viewer}
	db.EXPECT().ListMemberships(gomock.Any(), projectScope).Return(model.MembershipInfoSlice{projectMember}, nil)
	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	db.EXPECT().GetUser(gomock.Any(), uint64(9)).Return(target, nil)
	db.EXPECT().UpdateMemberRole(gomock.Any(), &query.UpdateMemberRoleRequest{OrgID: 1, ProjectID: 201, UserID: 9, Role: pb.Role_User}).Return(&model.Membership{
		ID: projectMember.ID, OrgID: xdb.NewID(1), ProjectID: xdb.NewID(201), UserID: target.ID, Role: pb.Role_User,
	}, nil)
	res, err = svc.ChangeMemberRole(projectAdmin, &pb.ChangeMemberRoleRequest{UserID: "9", Role: pb.Role_User, ProjectID: "201"})
	require.NoError(t, err)
	assert.Equal(t, pb.Scope_Project, res.Scope)
	assert.Equal(t, "test", res.ProjectAlias)
	events.requireEvent(t, wantEvent{
		Type:        pb.EventType_ProjectMemberRoleChanged,
		OrgID:       1,
		ProjectID:   201,
		ReferenceID: 9,
		Title:       "Member role changed",
		Description: "role of user@example.com changed from Viewer to User",
	})

	_, err = svc.ChangeMemberRole(projectAdmin, &pb.ChangeMemberRoleRequest{UserID: "9", Role: pb.Role_User, ProjectID: "202"})
	assert.EqualError(t, err, "forbidden: not allowed to grant role User in the project")
}

func TestService_DeleteMember(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	db := mocktrustycadb.NewMockOrgsDb(ctrl)
	events := recordEvents(db)
	az := newFakeAuthorizer(orgGrant(42, pb.Role_Owner), orgGrant(43, pb.Role_Admin), projectGrant(7, 201, pb.Role_Admin))
	svc := Service{db: db, authorizer: az}
	owner := testCtx("42", "1")
	admin := testCtx("43", "1")
	projectAdmin := testCtx("7", "1")
	orgScope := &query.ListMembershipsRequest{OrgID: 1, Scope: pb.Scope_Org}

	adminMember := &model.MembershipInfo{ID: xdb.NewID(10), OrgID: xdb.NewID(1), UserID: xdb.NewID(9), Email: "user@example.com", Role: pb.Role_Admin}
	ownerMember := &model.MembershipInfo{ID: xdb.NewID(11), OrgID: xdb.NewID(1), UserID: xdb.NewID(42), Email: "owner@example.com", Role: pb.Role_Owner}
	secondOwner := &model.MembershipInfo{ID: xdb.NewID(13), OrgID: xdb.NewID(1), UserID: xdb.NewID(44), Email: "owner2@example.com", Role: pb.Role_Owner}

	_, err := svc.DeleteMember(testCtx("42", ""), &pb.DeleteMemberRequest{UserID: "9"})
	assert.EqualError(t, err, "forbidden: org not selected")
	_, err = svc.DeleteMember(owner, &pb.DeleteMemberRequest{})
	assert.EqualError(t, err, "bad_request: invalid user ID")

	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(nil, errors.New("db failed"))
	_, err = svc.DeleteMember(owner, &pb.DeleteMemberRequest{UserID: "9"})
	assert.EqualError(t, err, "unexpected: request failed")

	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{adminMember}, nil)
	_, err = svc.DeleteMember(owner, &pb.DeleteMemberRequest{UserID: "99"})
	assert.EqualError(t, err, "not_found: unable to find member")

	// an Admin cannot remove an Owner
	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{ownerMember}, nil)
	_, err = svc.DeleteMember(admin, &pb.DeleteMemberRequest{UserID: "42"})
	assert.EqualError(t, err, "forbidden: not allowed to grant role Owner org-wide")

	// the last Owner cannot be removed
	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{ownerMember}, nil)
	db.EXPECT().ListMemberships(gomock.Any(), &query.ListMembershipsRequest{OrgID: 1, Scope: pb.Scope_Org, Role: pb.Role_Owner}).Return(model.MembershipInfoSlice{ownerMember}, nil)
	_, err = svc.DeleteMember(owner, &pb.DeleteMemberRequest{UserID: "42"})
	assert.EqualError(t, err, "conflict: the org must keep at least one owner")

	// an Owner can be removed when another Owner remains
	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{ownerMember, secondOwner}, nil)
	db.EXPECT().ListMemberships(gomock.Any(), &query.ListMembershipsRequest{OrgID: 1, Scope: pb.Scope_Org, Role: pb.Role_Owner}).Return(model.MembershipInfoSlice{ownerMember, secondOwner}, nil)
	db.EXPECT().DeleteMember(gomock.Any(), &query.DeleteMemberRequest{OrgID: 1, UserID: 44, Scope: pb.Scope_Org}).Return(int64(1), nil)
	_, err = svc.DeleteMember(owner, &pb.DeleteMemberRequest{UserID: "44"})
	require.NoError(t, err)
	events.requireEvent(t, wantEvent{
		Type:        pb.EventType_OrgMemberRemoved,
		OrgID:       1,
		ReferenceID: 44,
		Title:       "Member removed",
		Description: "owner2@example.com removed as Owner",
	})

	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{adminMember}, nil)
	db.EXPECT().DeleteMember(gomock.Any(), &query.DeleteMemberRequest{OrgID: 1, UserID: 9, Scope: pb.Scope_Org}).Return(int64(0), errors.New("db failed"))
	_, err = svc.DeleteMember(admin, &pb.DeleteMemberRequest{UserID: "9"})
	assert.EqualError(t, err, "unexpected: request failed")
	events.requireNone(t)

	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{adminMember}, nil)
	db.EXPECT().DeleteMember(gomock.Any(), &query.DeleteMemberRequest{OrgID: 1, UserID: 9, Scope: pb.Scope_Org}).Return(int64(1), nil)
	_, err = svc.DeleteMember(admin, &pb.DeleteMemberRequest{UserID: "9"})
	require.NoError(t, err)
	assert.Contains(t, az.invalidated, "user:9")
	events.requireEvent(t, wantEvent{
		Type:        pb.EventType_OrgMemberRemoved,
		OrgID:       1,
		ReferenceID: 9,
		Title:       "Member removed",
		Description: "user@example.com removed as Admin",
	})

	// project grant removed by a project Admin; the org-wide grant is untouched
	projectMember := &model.MembershipInfo{ID: xdb.NewID(12), OrgID: xdb.NewID(1), ProjectID: xdb.NewID(201), UserID: xdb.NewID(9), Email: "user@example.com", Role: pb.Role_User}
	db.EXPECT().ListMemberships(gomock.Any(), &query.ListMembershipsRequest{OrgID: 1, ProjectID: 201, Scope: pb.Scope_Project}).Return(model.MembershipInfoSlice{projectMember}, nil)
	db.EXPECT().DeleteMember(gomock.Any(), &query.DeleteMemberRequest{OrgID: 1, ProjectID: 201, UserID: 9, Scope: pb.Scope_Project}).Return(int64(1), nil)
	_, err = svc.DeleteMember(projectAdmin, &pb.DeleteMemberRequest{UserID: "9", ProjectID: "201"})
	require.NoError(t, err)
	events.requireEvent(t, wantEvent{
		Type:        pb.EventType_ProjectMemberRemoved,
		OrgID:       1,
		ProjectID:   201,
		ReferenceID: 9,
		Title:       "Member removed",
		Description: "user@example.com removed as User",
	})

	// a project Admin cannot remove an org-wide grant
	db.EXPECT().ListMemberships(gomock.Any(), orgScope).Return(model.MembershipInfoSlice{adminMember}, nil)
	_, err = svc.DeleteMember(projectAdmin, &pb.DeleteMemberRequest{UserID: "9"})
	assert.EqualError(t, err, "forbidden: not allowed to grant role Admin org-wide")
	events.requireNone(t)
}

func TestService_DeleteInvite(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	db := mocktrustycadb.NewMockOrgsDb(ctrl)
	events := recordEvents(db)
	svc := Service{db: db, authorizer: newFakeAuthorizer(orgGrant(42, pb.Role_Admin))}
	ctx := testCtx("42", "1")
	orgScope := &query.DeleteInviteRequest{OrgID: 1, Email: "invitee@example.com", Scope: pb.Scope_Org}
	projectScope := &query.DeleteInviteRequest{OrgID: 1, ProjectID: 201, Email: "invitee@example.com", Scope: pb.Scope_Project}

	_, err := svc.DeleteInvite(testCtx("42", ""), &pb.DeleteInviteRequest{Email: "a@b.c"})
	assert.EqualError(t, err, "forbidden: org not selected")
	_, err = svc.DeleteInvite(ctx, &pb.DeleteInviteRequest{})
	assert.EqualError(t, err, "bad_request: email is required")
	_, err = svc.DeleteInvite(ctx, &pb.DeleteInviteRequest{Email: "a@b.c", ProjectID: "bad"})
	assert.EqualError(t, err, "bad_request: invalid project ID")

	orgInvite := &model.Invite{ID: xdb.NewID(20), OrgID: xdb.NewID(1), InviterID: xdb.NewID(43), Email: "invitee@example.com", Role: pb.Role_Viewer}
	projectInvite := &model.Invite{ID: xdb.NewID(21), OrgID: xdb.NewID(1), ProjectID: xdb.NewID(201), InviterID: xdb.NewID(43), Email: "invitee@example.com", Role: pb.Role_User}
	find := func(projectID uint64) *gomock.Call {
		return db.EXPECT().GetInviteByOrgAndEmail(gomock.Any(), uint64(1), projectID, "invitee@example.com")
	}

	find(0).Return(nil, errors.New("db failed"))
	_, err = svc.DeleteInvite(ctx, &pb.DeleteInviteRequest{Email: "invitee@example.com"})
	assert.EqualError(t, err, "unexpected: request failed")
	find(0).Return(orgInvite, nil)
	db.EXPECT().DeleteInvite(gomock.Any(), orgScope).Return(nil, errors.New("db failed"))
	_, err = svc.DeleteInvite(ctx, &pb.DeleteInviteRequest{Email: "invitee@example.com"})
	assert.EqualError(t, err, "unexpected: request failed")
	events.requireNone(t)

	// the event has the address and the role of the deleted invitation
	find(0).Return(orgInvite, nil)
	db.EXPECT().DeleteInvite(gomock.Any(), orgScope).Return(model.InviteSlice{orgInvite}, nil)
	res, err := svc.DeleteInvite(ctx, &pb.DeleteInviteRequest{Email: " Invitee@example.com "})
	require.NoError(t, err)
	require.NotNil(t, res)
	events.requireEvent(t, wantEvent{
		Type:        pb.EventType_OrgMemberInviteDeleted,
		OrgID:       1,
		ReferenceID: 20,
		Title:       "Member invite deleted",
		Description: "invite of invitee@example.com as Viewer deleted",
	})

	find(201).Return(projectInvite, nil)
	db.EXPECT().DeleteInvite(gomock.Any(), projectScope).Return(model.InviteSlice{projectInvite}, nil)
	res, err = svc.DeleteInvite(ctx, &pb.DeleteInviteRequest{Email: "invitee@example.com", ProjectID: "201"})
	require.NoError(t, err)
	require.NotNil(t, res)
	events.requireEvent(t, wantEvent{
		Type:        pb.EventType_ProjectMemberInviteDeleted,
		OrgID:       1,
		ProjectID:   201,
		ReferenceID: 21,
		Title:       "Member invite deleted",
		Description: "invite of invitee@example.com as User deleted",
	})

	// no invitation matched: the call succeeds and records nothing
	find(0).Return(nil, notFoundErr("invite", 1))
	res, err = svc.DeleteInvite(ctx, &pb.DeleteInviteRequest{Email: "invitee@example.com"})
	require.NoError(t, err)
	require.NotNil(t, res)
	// nor one that was withdrawn since it was read
	find(201).Return(projectInvite, nil)
	db.EXPECT().DeleteInvite(gomock.Any(), projectScope).Return(model.InviteSlice{}, nil)
	res, err = svc.DeleteInvite(ctx, &pb.DeleteInviteRequest{Email: "invitee@example.com", ProjectID: "201"})
	require.NoError(t, err)
	require.NotNil(t, res)
	events.requireNone(t)
}

// TestService_PendingInvite_Grantable checks that a pending invitation is
// withdrawn, or replaced with one of another role, only by a caller who may
// grant its role: an Admin does neither to the invitation of an Owner. The
// mock refuses the calls that would change it.
func TestService_PendingInvite_Grantable(t *testing.T) {
	t.Parallel()

	const email = "invitee@example.com"
	pending := func(role pb.Role_Enum, expiresAt time.Time) *model.Invite {
		return &model.Invite{
			ID:        xdb.NewID(20),
			OrgID:     xdb.NewID(1),
			InviterID: xdb.NewID(42),
			Email:     email,
			Role:      role,
			ExpiresAt: xdb.Time(expiresAt),
		}
	}
	later, before := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)

	for _, tc := range []struct {
		name   string
		caller string
		invite *model.Invite
		err    string
	}{
		{
			name:   "invitation of an Owner by an Admin",
			caller: "43",
			invite: pending(pb.Role_Owner, later),
			err:    "forbidden: not allowed to grant role Owner org-wide",
		},
		{
			name:   "invitation of an Owner by an Owner",
			caller: "42",
			invite: pending(pb.Role_Owner, later),
		},
		{
			name:   "invitation of an Admin by an Admin",
			caller: "43",
			invite: pending(pb.Role_Admin, later),
		},
		{
			// it grants nothing any more
			name:   "expired invitation of an Owner by an Admin",
			caller: "43",
			invite: pending(pb.Role_Owner, before),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			db := mocktrustycadb.NewMockOrgsDb(gomock.NewController(t))
			events := recordEvents(db)
			svc := Service{
				db:         db,
				authorizer: newFakeAuthorizer(orgGrant(42, pb.Role_Owner), orgGrant(43, pb.Role_Admin)),
				server:     newFakeServer(t),
			}
			ctx := testCtx(tc.caller, "1")
			db.EXPECT().GetInviteByOrgAndEmail(gomock.Any(), uint64(1), uint64(0), email).Return(tc.invite, nil).Times(2)
			db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
			db.EXPECT().GetUserByEmail(gomock.Any(), email).Return(nil, sql.ErrNoRows)
			if tc.err == "" {
				db.EXPECT().DeleteInvite(gomock.Any(), gomock.Any()).Return(model.InviteSlice{tc.invite}, nil)
				db.EXPECT().CreateInvite(gomock.Any(), gomock.Any()).DoAndReturn(func(_ any, inv *model.Invite) (*model.Invite, error) {
					assert.Equal(t, pb.Role_Viewer, inv.Role)
					return inv, nil
				})
			}

			_, delErr := svc.DeleteInvite(ctx, &pb.DeleteInviteRequest{Email: email})
			_, addErr := svc.AddMember(ctx, &pb.AddMemberRequest{Email: email, Role: pb.Role_Viewer})
			if tc.err != "" {
				assert.EqualError(t, delErr, tc.err)
				assert.EqualError(t, addErr, tc.err)
				events.requireNone(t)
				return
			}
			require.NoError(t, delErr)
			require.NoError(t, addErr)
		})
	}
}

// TestService_DeleteInvite_Logged checks that a withdrawal is logged once
// with the scope, the address and the role of the invitation, and a request
// that matched none is not. It replaces the log formatter of the process: not
// parallel.
func TestService_DeleteInvite_Logged(t *testing.T) {
	var out bytes.Buffer
	prev := xlog.GetFormatter()
	xlog.SetFormatter(xlog.NewStringFormatter(&out))
	t.Cleanup(func() { xlog.SetFormatter(prev) })

	db := mocktrustycadb.NewMockOrgsDb(gomock.NewController(t))
	events := recordEvents(db)
	svc := Service{db: db, authorizer: newFakeAuthorizer(orgGrant(42, pb.Role_Admin))}
	ctx := testCtx("42", "1")
	projectScope := &query.DeleteInviteRequest{OrgID: 1, ProjectID: 201, Email: "invitee@example.com", Scope: pb.Scope_Project}
	req := &pb.DeleteInviteRequest{Email: "invitee@example.com", ProjectID: "201"}

	invite := &model.Invite{ID: xdb.NewID(21), OrgID: xdb.NewID(1), ProjectID: xdb.NewID(201), InviterID: xdb.NewID(43), Email: "invitee@example.com", Role: pb.Role_User}
	db.EXPECT().GetInviteByOrgAndEmail(gomock.Any(), uint64(1), uint64(201), "invitee@example.com").Return(invite, nil).Times(2)
	db.EXPECT().DeleteInvite(gomock.Any(), projectScope).Return(nil, nil)
	_, err := svc.DeleteInvite(ctx, req)
	require.NoError(t, err)
	assert.Empty(t, out.String())
	events.requireNone(t)

	db.EXPECT().DeleteInvite(gomock.Any(), projectScope).Return(model.InviteSlice{invite}, nil)
	_, err = svc.DeleteInvite(ctx, req)
	require.NoError(t, err)
	line := out.String()
	assert.Equal(t, 1, strings.Count(line, "\n"), line)
	assert.Contains(t, line, " level=N ")
	assert.Contains(t, line, " status=invite_deleted org=_1 project=_201 invitee=invitee@example.com role=User\n")
}
