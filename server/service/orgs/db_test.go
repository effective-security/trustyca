package orgs

import (
	"context"
	"net/http"
	"os"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/x/flake"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// openTestDb opens the configured DB until the test ends
func openTestDb(t *testing.T) db.Provider {
	t.Helper()
	cfg, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	provider, err := db.New(cfg.SQL.DataSource, os.DirFS(cfg.SQL.MigrationsDir), 0, 0, flake.DefaultIDGenerator)
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, provider.Close()) })
	return provider
}

// eventsDb is the DB of a service whose events are recorded before the call
// returns: the provider records them on a goroutine, which would outlive the
// test and its org
type eventsDb struct {
	db.Provider
	t *testing.T
}

func (d *eventsDb) TryCreateEvent(evt *model.Event) {
	_, err := d.CreateEvent(d.t.Context(), evt)
	assert.NoError(d.t, err)
}

// newTestOwner registers a user, who is deleted when the test ends
func newTestOwner(t *testing.T, provider db.Provider) *model.User {
	t.Helper()
	ctx := t.Context()
	id := provider.NextID().String()
	login := &model.Login{
		ExternalID: id,
		Name:       t.Name(),
		Email:      id + "@example.com",
		Provider:   pb.IDP_Github,
	}
	_, owner, err := provider.LoginUser(ctx, login)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := provider.DeleteUserByEmail(context.WithoutCancel(ctx), login.Email)
		assert.NoError(t, err)
	})
	return owner
}

// newTestOrg registers an org of the owner, which is deleted when the test ends
func newTestOrg(t *testing.T, provider db.Provider, owner *model.User) *model.Org {
	t.Helper()
	org, err := provider.RegisterOrg(t.Context(), &model.Org{Name: t.Name()}, owner.ID.UInt64())
	require.NoError(t, err)
	testutils.CleanupOrg(t, provider, org.ID.UInt64())
	return org
}

// requireAnswer checks the status of an error on both transports, and its text
func requireAnswer(t *testing.T, err error, httpStatus int, code codes.Code, msg string) {
	t.Helper()
	var he *httperror.Error
	require.True(t, errors.As(err, &he), "an httperror: %v", err)
	assert.Equal(t, httpStatus, he.HTTPStatus)
	assert.Equal(t, code, status.Code(err))
	assert.Equal(t, msg, he.Message)
}

// TestService_RefusedChange_Db covers over the DB the changes that it refuses
// for what the request says: the caller learns what to change
func TestService_RefusedChange_Db(t *testing.T) {
	t.Parallel()
	provider := openTestDb(t)
	owner := newTestOwner(t, provider)
	org, other := newTestOrg(t, provider, owner), newTestOrg(t, provider, owner)
	svc := &Service{db: &eventsDb{Provider: provider, t: t}, authorizer: authctx.NewAuthorizer(provider, nil)}
	ctx := testCtx(owner.ID.String(), org.ID.String())

	// the alias of a project is unique in its org
	const alias = "payments"
	project, err := svc.RegisterProject(ctx, &pb.RegisterProjectRequest{Alias: alias, Name: "Payments"})
	require.NoError(t, err)
	_, err = svc.RegisterProject(ctx, &pb.RegisterProjectRequest{Alias: " " + alias + " ", Name: "Again"})
	requireAnswer(t, err, http.StatusConflict, codes.AlreadyExists, "project alias is already used")
	_, err = svc.RegisterProject(testCtx(owner.ID.String(), other.ID.String()), &pb.RegisterProjectRequest{Alias: alias, Name: "Payments"})
	require.NoError(t, err)
	// an alias that is too long is a refused value, also with the words of the
	// driver for an alias that is taken
	worded := `duplicate key value violates unique constraint "` + db.UniqueProjectAlias + `" of the driver`
	require.Greater(t, len(worded), 64)
	_, err = svc.RegisterProject(ctx, &pb.RegisterProjectRequest{Alias: worded, Name: "Worded"})
	requireAnswer(t, err, http.StatusBadRequest, codes.InvalidArgument, "failed to register project")

	// an update that names no field changes nothing, one with the same name does
	const noField = "name or description is required"
	_, err = svc.UpdateProject(ctx, &pb.UpdateProjectRequest{ProjectID: project.ID, Name: " "})
	requireAnswer(t, err, http.StatusBadRequest, codes.InvalidArgument, noField)
	same, err := svc.UpdateProject(ctx, &pb.UpdateProjectRequest{ProjectID: project.ID, Name: project.Name})
	require.NoError(t, err)
	assert.Equal(t, project.Name, same.Name)
	described, err := svc.UpdateProject(ctx, &pb.UpdateProjectRequest{ProjectID: project.ID, Description: "Payments"})
	require.NoError(t, err)
	assert.Equal(t, project.Name, described.Name)
	assert.Equal(t, "Payments", described.Description)

	_, err = svc.UpdateOrg(ctx, &pb.UpdateOrgRequest{})
	requireAnswer(t, err, http.StatusBadRequest, codes.InvalidArgument, noField)
	updated, err := svc.UpdateOrg(ctx, &pb.UpdateOrgRequest{Name: org.Name})
	require.NoError(t, err)
	assert.Equal(t, org.Name, updated.Name)

	// an inactive project is no other answer than an alias that nobody has
	const notFound = "project not found"
	found, err := svc.GetProject(ctx, &pb.GetProjectRequest{Alias: alias})
	require.NoError(t, err)
	assert.Equal(t, project.ID, found.ID)
	id, err := xdb.ParseID(project.ID)
	require.NoError(t, err)
	_, err = provider.UpdateProject(ctx, &query.UpdateProjectRequest{ID: id.UInt64(), Status: pb.ItemStatus_Inactive})
	require.NoError(t, err)
	for _, name := range []string{alias, "nobody"} {
		_, err = svc.GetProject(ctx, &pb.GetProjectRequest{Alias: name})
		requireAnswer(t, err, http.StatusNotFound, codes.NotFound, notFound)
	}
}
