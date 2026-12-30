package pgsql_test

import (
	"strings"
	"sync"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_Invite(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_Invite")

	inviteeEmail := provider.NextID().String() + "@example.com"
	inviteeEmail2 := provider.NextID().String() + "@example.com"
	invite, err := provider.CreateInvite(ctx, &model.Invite{
		OrgID:     org.ID,
		InviterID: owner.ID,
		Email:     inviteeEmail,
		Role:      pb.Role_User,
	}, nil)
	require.NoError(t, err)
	assert.Equal(t, inviteeEmail, invite.Email)
	assert.Equal(t, pb.Role_User, invite.Role)

	got, err := provider.GetInvite(ctx, invite.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, invite.ID, got.ID)

	got2, err := provider.GetInviteByOrgAndEmail(ctx, org.ID.UInt64(), 0, inviteeEmail)
	require.NoError(t, err)
	assert.Equal(t, invite.ID, got2.ID)

	list, err := provider.GetOrgInvites(ctx, org.ID.UInt64())
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, invite.ID, list[0].ID)

	list, err = provider.GetUserInvites(ctx, inviteeEmail)
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, invite.ID, list[0].ID)

	// re-inviting with a different role updates the existing invite
	invite2, err := provider.CreateInvite(ctx, &model.Invite{
		OrgID:     org.ID,
		InviterID: owner.ID,
		Email:     inviteeEmail,
		Role:      pb.Role_Admin,
	}, nil)
	require.NoError(t, err)
	assert.Equal(t, pb.Role_Admin, invite2.Role)

	deleted, err := provider.DeleteInvite(ctx, &query.DeleteInviteRequest{
		OrgID: org.ID.UInt64(),
		Email: inviteeEmail,
	})
	require.NoError(t, err)
	require.Len(t, deleted, 1)
	assert.Equal(t, invite.ID.UInt64(), deleted[0].ID.UInt64())
	assert.Equal(t, pb.Role_Admin, deleted[0].Role, "the role of the re-issued invite")

	_, err = provider.GetInvite(ctx, invite.ID.UInt64())
	assert.ErrorContains(t, err, "record not found")

	invite3, err := provider.CreateInvite(ctx, &model.Invite{
		OrgID:     org.ID,
		InviterID: owner.ID,
		Email:     inviteeEmail2,
		Role:      pb.Role_User,
	}, nil)
	require.NoError(t, err)
	assert.Equal(t, pb.Role_User, invite3.Role)

	count, err := provider.DeleteInviteByID(ctx, invite3.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, 1, count)

	_, err = provider.GetInvite(ctx, invite3.ID.UInt64())
	assert.ErrorContains(t, err, "record not found")
}

// Test_DeleteInvite_Scopes checks that a delete returns the invites it
// deleted, those of the requested scope only, and none when nothing matched
func Test_DeleteInvite_Scopes(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_DeleteInvite_Scopes")
	orgID := org.ID.UInt64()

	projectID := provider.NextID()
	project, err := provider.RegisterProject(ctx, &model.Project{
		ID:     projectID,
		OrgID:  org.ID,
		Alias:  "p" + projectID.String(),
		Name:   "Test_DeleteInvite_Scopes",
		Status: pb.ItemStatus_Active,
	})
	require.NoError(t, err)

	email := provider.NextID().String() + "@example.com"
	newInvite := func(projectID xdb.ID, role pb.Role_Enum) *model.Invite {
		t.Helper()
		invite, err := provider.CreateInvite(ctx, &model.Invite{
			OrgID:     org.ID,
			ProjectID: projectID,
			InviterID: owner.ID,
			Email:     email,
			Role:      role,
		}, nil)
		require.NoError(t, err)
		return invite
	}
	requireInvite := func(want, got *model.Invite) {
		t.Helper()
		assert.Equal(t, want.ID.UInt64(), got.ID.UInt64())
		assert.Equal(t, orgID, got.OrgID.UInt64())
		assert.Equal(t, want.ProjectID.UInt64(), got.ProjectID.UInt64())
		assert.Equal(t, owner.ID.UInt64(), got.InviterID.UInt64())
		assert.Equal(t, email, got.Email)
		assert.Equal(t, want.Role, got.Role)
	}
	var orgWide xdb.ID
	orgInvite := newInvite(orgWide, pb.Role_Viewer)
	projectInvite := newInvite(project.ID, pb.Role_User)

	orgScope := &query.DeleteInviteRequest{OrgID: orgID, Email: strings.ToUpper(email), Scope: pb.Scope_Org}
	projectScope := &query.DeleteInviteRequest{OrgID: orgID, ProjectID: project.ID.UInt64(), Email: email, Scope: pb.Scope_Project}

	// another org does not have the invite
	deleted, err := provider.DeleteInvite(ctx, &query.DeleteInviteRequest{OrgID: provider.NextID().UInt64(), Email: email, Scope: pb.Scope_Org})
	require.NoError(t, err)
	assert.Empty(t, deleted)

	deleted, err = provider.DeleteInvite(ctx, orgScope)
	require.NoError(t, err)
	require.Len(t, deleted, 1)
	requireInvite(orgInvite, deleted[0])

	// it is gone, and the invite of the project is still pending
	deleted, err = provider.DeleteInvite(ctx, orgScope)
	require.NoError(t, err)
	assert.Empty(t, deleted)
	pending, err := provider.GetOrgInvites(ctx, orgID)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	requireInvite(projectInvite, pending[0])

	deleted, err = provider.DeleteInvite(ctx, projectScope)
	require.NoError(t, err)
	require.Len(t, deleted, 1)
	requireInvite(projectInvite, deleted[0])
	deleted, err = provider.DeleteInvite(ctx, projectScope)
	require.NoError(t, err)
	assert.Empty(t, deleted)

	// without a scope, the invites of every scope are deleted and returned
	orgInvite = newInvite(orgWide, pb.Role_Billing)
	projectInvite = newInvite(project.ID, pb.Role_Admin)
	deleted, err = provider.DeleteInvite(ctx, &query.DeleteInviteRequest{OrgID: orgID, Email: email})
	require.NoError(t, err)
	require.Len(t, deleted, 2)
	if deleted[0].ProjectID.UInt64() != 0 {
		deleted[0], deleted[1] = deleted[1], deleted[0]
	}
	requireInvite(orgInvite, deleted[0])
	requireInvite(projectInvite, deleted[1])
}

// Test_Invite_Roles checks that a caller limited to some roles neither replaces
// nor deletes a pending invite of another role, that an expired one is free,
// and that nil is no limit while an empty list allows no role
func Test_Invite_Roles(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_Invite_Roles")
	orgID := org.ID.UInt64()
	email := provider.NextID().String() + "@example.com"
	below := []pb.Role_Enum{pb.Role_Viewer, pb.Role_Admin}

	invite := func(role pb.Role_Enum, expiresAt time.Time, replaces []pb.Role_Enum) (*model.Invite, error) {
		return provider.CreateInvite(ctx, &model.Invite{
			OrgID:     org.ID,
			InviterID: owner.ID,
			Email:     email,
			Role:      role,
			ExpiresAt: xdb.Time(expiresAt),
		}, replaces)
	}
	withdraw := func(roles []pb.Role_Enum) int {
		t.Helper()
		deleted, err := provider.DeleteInvite(ctx, &query.DeleteInviteRequest{
			OrgID: orgID,
			Email: email,
			Scope: pb.Scope_Org,
			Roles: roles,
		})
		require.NoError(t, err)
		return len(deleted)
	}
	requireRole := func(role pb.Role_Enum) {
		t.Helper()
		got, err := provider.GetInviteByOrgAndEmail(ctx, orgID, 0, email)
		require.NoError(t, err)
		assert.Equal(t, role, got.Role)
	}
	later, before := time.Now().Add(time.Hour), time.Now().Add(-time.Hour)

	// the first invite replaces none
	_, err := invite(pb.Role_Owner, later, below)
	require.NoError(t, err)
	for _, roles := range [][]pb.Role_Enum{below, {}} {
		_, err = invite(pb.Role_Viewer, later, roles)
		require.ErrorIs(t, err, db.ErrInviteRole)
		assert.Zero(t, withdraw(roles))
		requireRole(pb.Role_Owner)
	}

	// a role of the list, and no limit
	_, err = invite(pb.Role_Admin, later, nil)
	require.NoError(t, err)
	_, err = invite(pb.Role_Viewer, later, below)
	require.NoError(t, err)
	requireRole(pb.Role_Viewer)
	assert.Equal(t, 1, withdraw(below))

	// an expired invite grants nothing
	_, err = invite(pb.Role_Owner, before, nil)
	require.NoError(t, err)
	_, err = invite(pb.Role_Viewer, before, below)
	require.NoError(t, err)
	_, err = invite(pb.Role_Owner, before, nil)
	require.NoError(t, err)
	assert.Equal(t, 1, withdraw(below))
}

// Test_CreateInvite_RolesRace invites an address as an Owner beside callers who
// may not take that role away: whatever the order, the invite of the Owner is
// the one that stays
func Test_CreateInvite_RolesRace(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_CreateInvite_RolesRace")
	below := []pb.Role_Enum{pb.Role_Viewer, pb.Role_Admin}
	const (
		rounds  = 20
		callers = 4
	)
	for range rounds {
		email := provider.NextID().String() + "@example.com"
		invite := func(role pb.Role_Enum, replaces []pb.Role_Enum) error {
			_, err := provider.CreateInvite(ctx, &model.Invite{
				OrgID:     org.ID,
				InviterID: owner.ID,
				Email:     email,
				Role:      role,
			}, replaces)
			return err
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			assert.NoError(t, invite(pb.Role_Owner, nil))
		})
		for range callers {
			wg.Go(func() {
				err := invite(pb.Role_Viewer, below)
				if err != nil {
					assert.ErrorIs(t, err, db.ErrInviteRole)
				}
			})
		}
		wg.Wait()
		got, err := provider.GetInviteByOrgAndEmail(ctx, org.ID.UInt64(), 0, email)
		require.NoError(t, err)
		require.Equal(t, pb.Role_Owner, got.Role)
	}
}

func Test_Invite_InvalidRequests(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_Invite_Invalid")

	_, err := provider.CreateInvite(ctx, &model.Invite{
		InviterID: owner.ID,
		Email:     "someone@example.com",
		Role:      pb.Role_User,
	}, nil)
	assert.EqualError(t, err, "invalid org_id")

	_, err = provider.DeleteInvite(ctx, &query.DeleteInviteRequest{})
	assert.EqualError(t, err, "orgID or email is required")

	_, err = provider.GetInvite(ctx, 123)
	assert.ErrorContains(t, err, "record not found")

	_ = org
}

func Test_AcceptInvite(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_AcceptInvite")

	inviteeID := provider.NextID()
	inviteeLogin := &model.Login{
		ID:         inviteeID,
		ExternalID: inviteeID.String(),
		Name:       "Invitee",
		Email:      inviteeID.String() + "@example.com",
		Provider:   pb.IDP_Google,
	}
	_, invitee, err := provider.LoginUser(ctx, inviteeLogin)
	require.NoError(t, err)
	defer func() {
		_, err := provider.DeleteUserByEmail(ctx, inviteeLogin.Email)
		assert.NoError(t, err)
	}()

	invite, err := provider.CreateInvite(ctx, &model.Invite{
		OrgID:     org.ID,
		InviterID: owner.ID,
		Email:     invitee.Email,
		Role:      pb.Role_Admin,
	}, nil)
	require.NoError(t, err)

	membership, err := provider.AcceptInvite(ctx, invite.ID.UInt64(), invitee.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, org.ID.UInt64(), membership.OrgID.UInt64())
	assert.Equal(t, invitee.ID.UInt64(), membership.UserID.UInt64())
	assert.Equal(t, pb.Role_Admin, membership.Role)

	// invite should be gone after acceptance
	_, err = provider.GetInvite(ctx, invite.ID.UInt64())
	assert.ErrorContains(t, err, "record not found")

	memberships, err := provider.ListMemberships(ctx, &query.ListMembershipsRequest{OrgID: org.ID.UInt64()})
	require.NoError(t, err)
	require.Len(t, memberships, 2) // owner + invitee
}

func Test_AcceptInvite_EmailMismatch(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_AcceptInvite_Mismatch")

	otherID := provider.NextID()
	otherLogin := &model.Login{
		ID:         otherID,
		ExternalID: otherID.String(),
		Name:       "Other",
		Email:      otherID.String() + "@example.com",
		Provider:   pb.IDP_Google,
	}
	_, other, err := provider.LoginUser(ctx, otherLogin)
	require.NoError(t, err)
	defer func() {
		_, err := provider.DeleteUserByEmail(ctx, otherLogin.Email)
		assert.NoError(t, err)
	}()

	invite, err := provider.CreateInvite(ctx, &model.Invite{
		OrgID:     org.ID,
		InviterID: owner.ID,
		Email:     "someone-else@example.com",
		Role:      pb.Role_User,
	}, nil)
	require.NoError(t, err)
	defer func() {
		_, err := provider.DeleteInvite(ctx, &query.DeleteInviteRequest{OrgID: org.ID.UInt64(), Email: invite.Email})
		assert.NoError(t, err)
	}()

	_, err = provider.AcceptInvite(ctx, invite.ID.UInt64(), other.ID.UInt64())
	assert.EqualError(t, err, "invite email does not match user email")
	// the refusal rolls back the delete: the invite stays pending
	_, err = provider.GetInvite(ctx, invite.ID.UInt64())
	assert.NoError(t, err)
}

// Test_AcceptInvite_Pending checks that an acceptance grants the invite as
// it is when it is deleted, and nothing for an invite that is gone or
// expired
func Test_AcceptInvite_Pending(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_AcceptInvite_Pending")

	inviteeID := provider.NextID()
	inviteeLogin := &model.Login{
		ID:         inviteeID,
		ExternalID: inviteeID.String(),
		Name:       "Invitee",
		Email:      inviteeID.String() + "@example.com",
		Provider:   pb.IDP_Google,
	}
	_, invitee, err := provider.LoginUser(ctx, inviteeLogin)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := provider.DeleteUserByEmail(ctx, inviteeLogin.Email)
		assert.NoError(t, err)
	})
	members := func() int {
		list, err := provider.ListMemberships(ctx, &query.ListMembershipsRequest{OrgID: org.ID.UInt64()})
		require.NoError(t, err)
		return len(list)
	}
	newInvite := func(expiresAt time.Time) *model.Invite {
		invite, err := provider.CreateInvite(ctx, &model.Invite{
			OrgID:     org.ID,
			InviterID: owner.ID,
			Email:     invitee.Email,
			Role:      pb.Role_Admin,
			ExpiresAt: xdb.Time(expiresAt),
		}, nil)
		require.NoError(t, err)
		t.Cleanup(func() {
			_, _ = provider.DeleteInviteByID(ctx, invite.ID.UInt64())
		})
		return invite
	}

	// a withdrawn invite grants nothing
	invite := newInvite(time.Now().Add(time.Hour))
	count, err := provider.DeleteInviteByID(ctx, invite.ID.UInt64())
	require.NoError(t, err)
	require.EqualValues(t, 1, count)
	_, err = provider.AcceptInvite(ctx, invite.ID.UInt64(), invitee.ID.UInt64())
	assert.ErrorContains(t, err, "record not found")
	assert.Equal(t, 1, members(), "the owner only")

	// an expired invite grants nothing and stays for the cleanup
	invite = newInvite(time.Now().Add(-time.Hour))
	_, err = provider.AcceptInvite(ctx, invite.ID.UInt64(), invitee.ID.UInt64())
	assert.EqualError(t, err, "invite expired")
	_, err = provider.GetInvite(ctx, invite.ID.UInt64())
	assert.NoError(t, err)
	assert.Equal(t, 1, members())

	// the invite is re-issued with another role and expiry: the row is
	// updated in place, and the grant has the role it has when it is taken
	invite = newInvite(time.Now().Add(time.Hour))
	_, err = provider.CreateInvite(ctx, &model.Invite{
		OrgID:     org.ID,
		InviterID: owner.ID,
		Email:     invitee.Email,
		Role:      pb.Role_Viewer,
	}, nil)
	require.NoError(t, err)

	// concurrent acceptances of one invite: the delete locks the row, so
	// only the first grants it and the others do not find it
	const callers = 4
	var (
		wg       sync.WaitGroup
		start    = make(chan struct{})
		granted  = make(chan *model.Membership, callers)
		notFound = make(chan error, callers)
	)
	for range callers {
		wg.Go(func() {
			<-start
			m, err := provider.AcceptInvite(ctx, invite.ID.UInt64(), invitee.ID.UInt64())
			if err != nil {
				notFound <- err
				return
			}
			granted <- m
		})
	}
	close(start)
	wg.Wait()
	close(granted)
	close(notFound)

	require.Len(t, granted, 1)
	m := <-granted
	assert.Equal(t, pb.Role_Viewer, m.Role, "the role of the re-issued invite")
	assert.Equal(t, invitee.ID.UInt64(), m.UserID.UInt64())
	assert.Len(t, notFound, callers-1)
	for err := range notFound {
		assert.ErrorContains(t, err, "record not found")
	}
	assert.Equal(t, 2, members())
	_, err = provider.GetInvite(ctx, invite.ID.UInt64())
	assert.ErrorContains(t, err, "record not found")
}

func Test_AcceptInvites_GrantFails(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_AcceptInvites_GrantFails")

	inviteeID := provider.NextID()
	inviteeEmail := inviteeID.String() + "@example.com"
	invite, err := provider.CreateInvite(ctx, &model.Invite{
		OrgID:     org.ID,
		InviterID: owner.ID,
		Email:     inviteeEmail,
		Role:      pb.Role_User,
	}, nil)
	require.NoError(t, err)

	// the user is not registered: the grant violates its foreign key, and
	// the invite stays pending for a later login
	accepted, err := provider.AcceptInvites(ctx, &model.User{ID: inviteeID, Email: inviteeEmail})
	require.NoError(t, err)
	assert.Empty(t, accepted)

	pending, err := provider.GetUserInvites(ctx, inviteeEmail)
	require.NoError(t, err)
	require.Len(t, pending, 1)
	assert.Equal(t, invite.ID.UInt64(), pending[0].ID.UInt64())

	inviteeLogin := &model.Login{
		ID:         inviteeID,
		ExternalID: inviteeID.String(),
		Name:       "Invitee",
		Email:      inviteeEmail,
		Provider:   pb.IDP_Github,
	}
	_, invitee, err := provider.LoginUser(ctx, inviteeLogin)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := provider.DeleteUserByEmail(ctx, inviteeLogin.Email)
		assert.NoError(t, err)
	})

	accepted, err = provider.AcceptInvites(ctx, invitee)
	require.NoError(t, err)
	require.Len(t, accepted, 1)
	assert.Equal(t, org.ID.UInt64(), accepted[0].OrgID.UInt64())
	assert.Equal(t, invitee.ID.UInt64(), accepted[0].UserID.UInt64())
	assert.Equal(t, pb.Role_User, accepted[0].Role)

	pending, err = provider.GetUserInvites(ctx, inviteeEmail)
	require.NoError(t, err)
	assert.Empty(t, pending)
}

// Test_Invite_DeletedScope covers an invitation to an org or to a project
// that is deleted: none is created, also by a request that began before the
// deletion was committed, which waits for it
func Test_Invite_DeletedScope(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_Invite_DeletedScope")
	project, err := provider.RegisterProject(ctx, &model.Project{OrgID: org.ID, Name: "Invited"})
	require.NoError(t, err)
	_, other := setupOwnerAndOrg(t, "Test_Invite_DeletedScope Other")

	invitation := func(orgID, projectID xdb.ID) *model.Invite {
		return &model.Invite{
			OrgID:     orgID,
			ProjectID: projectID,
			InviterID: owner.ID,
			Email:     provider.NextID().String() + "@example.com",
			Role:      pb.Role_User,
		}
	}
	// refused checks that the scope is not found and that nothing is stored
	refused := func(t *testing.T, invite *model.Invite, err error) {
		t.Helper()
		require.Error(t, err)
		assert.True(t, db.IsNotFound(err), "%v", err)
		list, err := provider.GetUserInvites(ctx, invite.Email)
		require.NoError(t, err)
		assert.Empty(t, list)
	}
	// duringDeletion creates the invitation while a transaction that deleted
	// the scope is not committed yet, and returns the error of the creation
	duringDeletion := func(t *testing.T, invite *model.Invite, deletion func(tx db.Provider) error) error {
		t.Helper()
		holder, err := provider.BeginTx(ctx, nil)
		require.NoError(t, err)
		defer func() { _ = holder.Close() }()
		var pid int
		require.NoError(t, holder.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid))
		require.NoError(t, deletion(holder.(db.Provider)))

		done := make(chan error, 1)
		go func() {
			_, err := provider.CreateInvite(ctx, invite, nil)
			done <- err
		}()
		require.Eventually(t, func() bool {
			var waiting bool
			err := provider.QueryRowContext(ctx, blockedByQuery, pid).Scan(&waiting)
			return err == nil && waiting
		}, 10*time.Second, 5*time.Millisecond, "the invitation waits for the deletion")
		require.NoError(t, holder.Commit())
		return <-done
	}

	// a project of another org is no project of the invitation
	invite := invitation(other.ID, project.ID)
	_, err = provider.CreateInvite(ctx, invite, nil)
	refused(t, invite, err)

	// the project is deleted beside its invitation, and stays deleted
	invite = invitation(org.ID, project.ID)
	err = duringDeletion(t, invite, func(tx db.Provider) error {
		_, err := tx.UpdateProject(ctx, &query.UpdateProjectRequest{
			ID:     project.ID.UInt64(),
			Status: pb.ItemStatus_Inactive,
		})
		return err
	})
	refused(t, invite, err)
	invite = invitation(org.ID, project.ID)
	_, err = provider.CreateInvite(ctx, invite, nil)
	refused(t, invite, err)

	// the org still invites
	invite = invitation(org.ID, xdb.ID(0))
	_, err = provider.CreateInvite(ctx, invite, nil)
	require.NoError(t, err)

	// the org is deleted beside an invitation, and stays deleted
	invite = invitation(org.ID, xdb.ID(0))
	err = duringDeletion(t, invite, func(tx db.Provider) error {
		_, err := tx.UpdateOrg(ctx, &query.UpdateOrgRequest{
			ID:     org.ID.UInt64(),
			Status: pb.ItemStatus_Inactive,
		})
		return err
	})
	refused(t, invite, err)
	invite = invitation(org.ID, xdb.ID(0))
	_, err = provider.CreateInvite(ctx, invite, nil)
	refused(t, invite, err)
}
