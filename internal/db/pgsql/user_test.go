package pgsql_test

import (
	"fmt"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestLoginUser(t *testing.T) {
	id := provider.NextID()
	name := fmt.Sprintf("user-%d", id.UInt64())
	email := name + "@trustyca.com"

	u1 := &model.Login{
		Provider:     pb.IDP_Google,
		Name:         name,
		Email:        email,
		AccessToken:  "12334",
		RefreshToken: "rt1",
		ExternalID:   fmt.Sprintf("%d", id.UInt64()+13),
	}
	u2 := &model.Login{
		Provider:     pb.IDP_Github,
		Name:         name,
		Email:        email,
		AccessToken:  "12335",
		RefreshToken: "rt2",
		ExternalID:   fmt.Sprintf("%d", id.UInt64()+17),
	}

	login1, user, err := provider.LoginUser(ctx, u1)
	require.NoError(t, err)
	defer func() {
		_, err := provider.DeleteUserByEmail(ctx, u1.Email)
		assert.NoError(t, err)
	}()

	assert.NotNil(t, user)
	assert.Equal(t, name, user.Name)
	assert.Equal(t, email, user.Email)
	// the first login should create a new user with the same ID
	assert.Equal(t, login1.ID.UInt64(), user.ID.UInt64())
	assert.Equal(t, uint32(1), login1.Count)

	login2, guser, err := provider.LoginUser(ctx, u2)
	require.NoError(t, err)
	defer func() {
		_, err := provider.DeleteUserByEmail(ctx, u2.Email)
		assert.NoError(t, err)
	}()

	assert.NotNil(t, guser)
	assert.Equal(t, name, guser.Name)
	assert.Equal(t, email, guser.Email)
	require.Equal(t, user.ID, guser.ID)
	assert.NotEqual(t, login2.ID.UInt64(), guser.ID.UInt64())
	assert.Equal(t, user.ID.UInt64(), guser.ID.UInt64())
	assert.Equal(t, uint32(1), login2.Count)

	login1x, user2, err := provider.LoginUser(ctx, u1)
	require.NoError(t, err)
	assert.NotNil(t, user2)
	assert.Equal(t, name, user2.Name)
	assert.Equal(t, user.ID, user2.ID)
	assert.Equal(t, uint32(2), login1x.Count)

	user3, err := provider.GetUser(ctx, user2.ID.UInt64())
	require.NoError(t, err)
	require.NotNil(t, user3)
	assert.Equal(t, name, user3.Name)

	user4, err := provider.GetUserByEmail(ctx, email)
	require.NoError(t, err)
	require.NotNil(t, user4)
	assert.Equal(t, user3, user3)

	list, err := provider.GetLoginsByEmail(ctx, user2.Email)
	require.NoError(t, err)
	assert.Len(t, list, 2)
}

func TestGetUsersByEmail(t *testing.T) {
	list, err := provider.GetLoginsByEmail(ctx, "denis@trustyca.com")
	require.NoError(t, err)
	assert.Empty(t, list)

	_, err = provider.GetUser(ctx, 123)
	assert.EqualError(t, err, "record not found: user: 123")

	_, err = provider.GetUserByEmail(ctx, "123")
	assert.EqualError(t, err, "record not found: user: 123")
}

func TestUpdateUser(t *testing.T) {
	id := provider.NextID()
	email := id.String() + "@trustyca.com"
	login := &model.Login{
		ID:         id,
		ExternalID: id.String(),
		Name:       "Original Name",
		Email:      email,
		Provider:   pb.IDP_Google,
	}
	_, user, err := provider.LoginUser(ctx, login)
	require.NoError(t, err)
	defer func() {
		_, err := provider.DeleteUserByEmail(ctx, email)
		assert.NoError(t, err)
	}()

	updated, err := provider.UpdateUser(ctx, user.ID.UInt64(), "Updated Name", true)
	require.NoError(t, err)
	assert.Equal(t, "Updated Name", updated.Name)
	assert.True(t, updated.EmailVerified)

	_, err = provider.UpdateUser(ctx, user.ID.UInt64(), "", false)
	assert.EqualError(t, err, `invalid name: ""`)

	_, err = provider.UpdateUser(ctx, 123, "Some Name", false)
	assert.EqualError(t, err, "record not found: user: 123")
}

func TestDeleteUser(t *testing.T) {
	id := provider.NextID()
	email := id.String() + "@trustyca.com"
	login := &model.Login{
		ID:         id,
		ExternalID: id.String(),
		Name:       "Delete Me",
		Email:      email,
		Provider:   pb.IDP_Google,
	}
	_, user, err := provider.LoginUser(ctx, login)
	require.NoError(t, err)

	counts, err := provider.DeleteUser(ctx, user.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, 1, counts["trustyca.login"])
	assert.EqualValues(t, 1, counts["trustyca.user"])

	_, err = provider.GetUser(ctx, user.ID.UInt64())
	assert.ErrorContains(t, err, "record not found")

	_, err = provider.DeleteUser(ctx, 123)
	assert.EqualError(t, err, "record not found: user: 123")
}

func TestGetAndDeleteLogin(t *testing.T) {
	id := provider.NextID()
	email := id.String() + "@trustyca.com"
	login := &model.Login{
		ID:         id,
		ExternalID: id.String(),
		Name:       "Login User",
		Email:      email,
		Provider:   pb.IDP_Google,
	}
	loggedIn, _, err := provider.LoginUser(ctx, login)
	require.NoError(t, err)
	defer func() {
		_, err := provider.DeleteUserByEmail(ctx, email)
		assert.NoError(t, err)
	}()

	got, err := provider.GetLogin(ctx, loggedIn.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, loggedIn.Email, got.Email)

	count, err := provider.DeleteLogin(ctx, loggedIn.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, 1, count)

	_, err = provider.GetLogin(ctx, loggedIn.ID.UInt64())
	assert.ErrorContains(t, err, "record not found")
}

// Test_IsEmailAdmitted follows an address through what admits it to the
// login by email: an invite, until its time passes or it is accepted, and
// then the user. Every step asks with the address as the service passes it,
// in lower case, and as someone types it.
func Test_IsEmailAdmitted(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_IsEmailAdmitted")
	email := "invitee." + provider.NextID().String() + "@example.com"
	typed := strings.ToUpper(email)

	requireAdmitted := func(t *testing.T, exp bool, step string) {
		t.Helper()
		for _, address := range []string{email, typed} {
			admitted, err := provider.IsEmailAdmitted(ctx, address)
			require.NoError(t, err, "%s: %s", step, address)
			assert.Equal(t, exp, admitted, "%s: %s", step, address)
		}
	}
	// invite creates the org-wide invite of the address, or replaces it
	invite := func(t *testing.T, expiresAt time.Time) {
		t.Helper()
		_, err := provider.CreateInvite(ctx, &model.Invite{
			OrgID:     org.ID,
			InviterID: owner.ID,
			Email:     typed,
			Role:      pb.Role_User,
			ExpiresAt: xdb.Time(expiresAt),
		}, nil)
		require.NoError(t, err)
	}

	requireAdmitted(t, false, "neither a user nor an invite")

	// an invite past its time admits nothing, as GetUserInvites lists none
	invite(t, time.Now().Add(-time.Hour))
	requireAdmitted(t, false, "an expired invite")
	pending, err := provider.GetUserInvites(ctx, email)
	require.NoError(t, err)
	assert.Empty(t, pending)

	invite(t, time.Time{})
	requireAdmitted(t, true, "an invite")
	pending, err = provider.GetUserInvites(ctx, email)
	require.NoError(t, err)
	assert.Len(t, pending, 1)

	// the acceptance of a first login: the user is registered while the
	// invite is still there, and the invite is deleted after that. The
	// address is admitted in every state it passes through.
	_, user, err := provider.LoginUser(ctx, &model.Login{
		ExternalID: email,
		Name:       "Invitee",
		Email:      typed,
		Provider:   pb.IDP_Google,
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := provider.DeleteUserByEmail(ctx, email)
		assert.NoError(t, err)
	})
	requireAdmitted(t, true, "a user and an invite")

	accepted, err := provider.AcceptInvites(ctx, user)
	require.NoError(t, err)
	require.Len(t, accepted, 1)
	pending, err = provider.GetUserInvites(ctx, email)
	require.NoError(t, err)
	assert.Empty(t, pending)
	requireAdmitted(t, true, "a user")

	// a user with an expired invite is still a user
	invite(t, time.Now().Add(-time.Hour))
	requireAdmitted(t, true, "a user and an expired invite")

	deleted, err := provider.DeleteUserByEmail(ctx, email)
	require.NoError(t, err)
	assert.NotEmpty(t, deleted)
	requireAdmitted(t, false, "no user and an expired invite")
}
