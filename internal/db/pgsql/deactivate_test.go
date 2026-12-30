package pgsql_test

import (
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// inviteTo invites a new address to the org, or to the project when it is
// not zero, and returns the address
func inviteTo(t *testing.T, owner *model.User, orgID, projectID xdb.ID) string {
	t.Helper()
	email := provider.NextID().String() + "@example.com"
	_, err := provider.CreateInvite(ctx, &model.Invite{
		OrgID:     orgID,
		ProjectID: projectID,
		InviterID: owner.ID,
		Email:     email,
		Role:      pb.Role_User,
	}, nil)
	require.NoError(t, err)
	return email
}

// newProject registers an active project of the org
func newProject(t *testing.T, orgID xdb.ID, name string) *model.Project {
	t.Helper()
	id := provider.NextID()
	project, err := provider.RegisterProject(ctx, &model.Project{
		ID:     id,
		OrgID:  orgID,
		Alias:  "p" + id.String(),
		Name:   name,
		Status: pb.ItemStatus_Active,
	})
	require.NoError(t, err)
	return project
}

// requireAdmitted checks whether an invitation admits the address
func requireAdmitted(t *testing.T, email string, exp bool) {
	t.Helper()
	admitted, err := provider.IsEmailAdmitted(ctx, email)
	require.NoError(t, err)
	assert.Equal(t, exp, admitted, email)
	invites, err := provider.GetUserInvites(ctx, email)
	require.NoError(t, err)
	if exp {
		assert.Len(t, invites, 1, email)
	} else {
		assert.Empty(t, invites, email)
	}
}

// Test_DeactivateOrg checks that the invitations of an org end with it: the
// ones of the org and of its projects, and no invitation of another org
func Test_DeactivateOrg(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_DeactivateOrg")
	_, other := setupOwnerAndOrg(t, "Test_DeactivateOrg other")
	project := newProject(t, org.ID, "Test_DeactivateOrg")

	var orgWide xdb.ID
	invited := inviteTo(t, owner, org.ID, orgWide)
	invitedToProject := inviteTo(t, owner, org.ID, project.ID)
	invitedElsewhere := inviteTo(t, owner, other.ID, orgWide)

	res, err := provider.DeactivateOrg(ctx, org.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, org.ID.UInt64(), res.ID.UInt64())
	assert.Equal(t, pb.ItemStatus_Inactive, res.Status)
	assert.Equal(t, org.Name, res.Name)

	got, err := provider.GetOrg(ctx, org.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.ItemStatus_Inactive, got.Status)
	pending, err := provider.GetOrgInvites(ctx, org.ID.UInt64())
	require.NoError(t, err)
	assert.Empty(t, pending)
	requireAdmitted(t, invited, false)
	requireAdmitted(t, invitedToProject, false)

	// the other org and its invitation are as they were
	requireAdmitted(t, invitedElsewhere, true)
	got, err = provider.GetOrg(ctx, other.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.ItemStatus_Active, got.Status)

	// again: the org is inactive already
	res, err = provider.DeactivateOrg(ctx, org.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.ItemStatus_Inactive, res.Status)

	_, err = provider.DeactivateOrg(ctx, provider.NextID().UInt64())
	require.Error(t, err)
	assert.True(t, db.IsNotFound(err), "%v", err)
}

// Test_DeactivateProject checks that the invitations of a project end with
// it, and that the ones of its org and of the other projects stay. A project
// of another org is not found and keeps its status and its invitations.
func Test_DeactivateProject(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_DeactivateProject")
	_, other := setupOwnerAndOrg(t, "Test_DeactivateProject other")
	project := newProject(t, org.ID, "Test_DeactivateProject")
	sibling := newProject(t, org.ID, "Test_DeactivateProject sibling")

	var orgWide xdb.ID
	invited := inviteTo(t, owner, org.ID, project.ID)
	invitedToOrg := inviteTo(t, owner, org.ID, orgWide)
	invitedToSibling := inviteTo(t, owner, org.ID, sibling.ID)

	// the org of the caller is not the one of the project
	_, err := provider.DeactivateProject(ctx, other.ID.UInt64(), project.ID.UInt64())
	require.Error(t, err)
	assert.True(t, db.IsNotFound(err), "%v", err)
	got, err := provider.GetProject(ctx, project.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.ItemStatus_Active, got.Status)
	requireAdmitted(t, invited, true)

	res, err := provider.DeactivateProject(ctx, org.ID.UInt64(), project.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, project.ID.UInt64(), res.ID.UInt64())
	assert.Equal(t, pb.ItemStatus_Inactive, res.Status)

	got, err = provider.GetProject(ctx, project.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.ItemStatus_Inactive, got.Status)
	requireAdmitted(t, invited, false)
	requireAdmitted(t, invitedToOrg, true)
	requireAdmitted(t, invitedToSibling, true)
	got, err = provider.GetProject(ctx, sibling.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.ItemStatus_Active, got.Status)

	_, err = provider.DeactivateProject(ctx, org.ID.UInt64(), provider.NextID().UInt64())
	require.Error(t, err)
	assert.True(t, db.IsNotFound(err), "%v", err)
}
