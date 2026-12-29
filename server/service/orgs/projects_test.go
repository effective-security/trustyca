package orgs

import (
	"context"
	"math"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

func TestService_Projects(t *testing.T) {
	t.Parallel()

	ctrl := gomock.NewController(t)
	defer ctrl.Finish()

	db := mocktrustycadb.NewMockOrgsDb(ctrl)
	events := recordEvents(db)
	az := newFakeAuthorizer(orgGrant(42, pb.Role_Admin))
	svc := Service{db: db, authorizer: az}

	ctx := testCtx("42", "1")
	noOrg := testCtx("42", "")

	// register
	_, err := svc.RegisterProject(noOrg, &pb.RegisterProjectRequest{Name: "Test"})
	assert.EqualError(t, err, "forbidden: org not selected")

	_, err = svc.RegisterProject(ctx, &pb.RegisterProjectRequest{Name: "  "})
	assert.EqualError(t, err, "bad_request: name is required")

	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(&model.Org{ID: xdb.NewID(1), Status: pb.ItemStatus_Inactive}, nil)
	_, err = svc.RegisterProject(ctx, &pb.RegisterProjectRequest{Name: "Test"})
	assert.EqualError(t, err, "conflict: org is deleted")

	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	db.EXPECT().RegisterProject(gomock.Any(), gomock.Any()).DoAndReturn(func(_ any, p *model.Project) (*model.Project, error) {
		assert.Equal(t, uint64(1), p.OrgID.UInt64())
		assert.Equal(t, "test", p.Alias)
		assert.Equal(t, "Test", p.Name)
		return testProject, nil
	})
	project, err := svc.RegisterProject(ctx, &pb.RegisterProjectRequest{Name: " Test ", Alias: "test"})
	require.NoError(t, err)
	assert.Equal(t, "201", project.ID)
	assert.Equal(t, "1", project.OrgID)
	events.requireEvent(t, wantEvent{
		Type:        pb.EventType_ProjectCreated,
		OrgID:       1,
		ProjectID:   201,
		ReferenceID: 201,
		Title:       "Project created",
		Description: `project "Test" created`,
	})

	db.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil)
	db.EXPECT().RegisterProject(gomock.Any(), gomock.Any()).Return(nil, errors.New("duplicate"))
	_, err = svc.RegisterProject(ctx, &pb.RegisterProjectRequest{Name: "Test"})
	assert.EqualError(t, err, "unexpected: failed to register project")
	events.requireNone(t)

	// update
	_, err = svc.UpdateProject(ctx, &pb.UpdateProjectRequest{ProjectID: "bad"})
	assert.EqualError(t, err, "bad_request: invalid project ID")
	_, err = svc.UpdateProject(ctx, &pb.UpdateProjectRequest{ProjectID: "301", Name: "x"})
	assert.EqualError(t, err, "not_found: project not found", "project of another org")
	_, err = svc.UpdateProject(ctx, &pb.UpdateProjectRequest{ProjectID: "203", Name: "x"})
	assert.EqualError(t, err, "not_found: project not found", "inactive project")

	db.EXPECT().UpdateProject(gomock.Any(), &query.UpdateProjectRequest{ID: 201, Name: "Renamed", Description: "d"}).Return(&model.Project{
		ID: xdb.NewID(201), OrgID: xdb.NewID(1), Alias: "test", Name: "Renamed", Status: pb.ItemStatus_Active,
	}, nil)
	project, err = svc.UpdateProject(ctx, &pb.UpdateProjectRequest{ProjectID: "201", Name: " Renamed ", Description: "d"})
	require.NoError(t, err)
	assert.Equal(t, "Renamed", project.Name)
	assert.Contains(t, az.invalidated, "project:201")
	events.requireEvent(t, wantEvent{
		Type:        pb.EventType_ProjectUpdated,
		OrgID:       1,
		ProjectID:   201,
		ReferenceID: 201,
		Title:       "Project updated",
		Description: `project "Renamed" updated`,
	})

	// get by ID and by alias
	project, err = svc.GetProject(ctx, &pb.GetProjectRequest{ProjectID: "201"})
	require.NoError(t, err)
	assert.Equal(t, "test", project.Alias)

	_, err = svc.GetProject(ctx, &pb.GetProjectRequest{})
	assert.EqualError(t, err, "bad_request: project ID or alias is required")

	db.EXPECT().FindProject(gomock.Any(), uint64(1), "test").Return(testProject, nil)
	project, err = svc.GetProject(ctx, &pb.GetProjectRequest{Alias: "test"})
	require.NoError(t, err)
	assert.Equal(t, "201", project.ID)

	db.EXPECT().FindProject(gomock.Any(), uint64(1), "nope").Return(nil, notFoundErr("project", "nope"))
	_, err = svc.GetProject(ctx, &pb.GetProjectRequest{Alias: "nope"})
	assert.EqualError(t, err, "not_found: project not found")

	// by alias resolves the project and authorizes project:read for it:
	// a project-only member of 201 cannot read project 203 by alias
	projectOnly := Service{db: db, authorizer: newFakeAuthorizer(projectGrant(7, 201, pb.Role_Admin))}
	db.EXPECT().FindProject(gomock.Any(), uint64(1), "test").Return(testProject, nil)
	project, err = projectOnly.GetProject(testCtx("7", "1"), &pb.GetProjectRequest{Alias: "test"})
	require.NoError(t, err)
	assert.Equal(t, "201", project.ID)
	other := &model.Project{ID: xdb.NewID(202), OrgID: xdb.NewID(1), Alias: "other", Name: "Other", Status: pb.ItemStatus_Active}
	db.EXPECT().FindProject(gomock.Any(), uint64(1), "other").Return(other, nil)
	_, err = projectOnly.GetProject(testCtx("7", "1"), &pb.GetProjectRequest{Alias: "other"})
	assert.EqualError(t, err, "not_found: project not found")

	// list: org Admin lists all projects
	db.EXPECT().ListProjects(gomock.Any(), &query.ListProjectsRequest{OrgID: 1, Limit: xdb.DefaultPageSize}).Return(&model.ProjectResult{
		Rows: model.ProjectSlice{testProject},
	}, nil)
	list, err := svc.ListProjects(ctx, &pb.ListProjectsRequest{})
	require.NoError(t, err)
	require.Len(t, list.Projects, 1)

	// list: a project-only member sees only granted projects
	db.EXPECT().ListProjects(gomock.Any(), &query.ListProjectsRequest{OrgID: 1, IDs: []uint64{201}, Limit: xdb.DefaultPageSize}).Return(&model.ProjectResult{
		Rows: model.ProjectSlice{testProject},
	}, nil)
	list, err = projectOnly.ListProjects(testCtx("7", "1"), &pb.ListProjectsRequest{})
	require.NoError(t, err)
	require.Len(t, list.Projects, 1)

	// list: a member without any grant in the org gets nothing without a DB call
	list, err = projectOnly.ListProjects(testCtx("8", "1"), &pb.ListProjectsRequest{})
	require.NoError(t, err)
	assert.Empty(t, list.Projects)

	db.EXPECT().ListProjects(gomock.Any(), gomock.Any()).Return(nil, errors.New("db failed"))
	_, err = svc.ListProjects(ctx, &pb.ListProjectsRequest{Limit: 5})
	assert.EqualError(t, err, "unexpected: failed to list projects")

	// list: the cursor of the previous page continues the listing by name
	next := query.EncodeNameCursor("Test", xdb.NewID(201))
	cursor, err := query.ParseNameCursor(next)
	require.NoError(t, err)
	db.EXPECT().ListProjects(gomock.Any(), &query.ListProjectsRequest{OrgID: 1, Limit: xdb.DefaultPageSize, Cursor: cursor}).Return(&model.ProjectResult{
		Rows:        model.ProjectSlice{testProject},
		HasNextPage: true,
		Cursor:      next,
	}, nil)
	list, err = svc.ListProjects(ctx, &pb.ListProjectsRequest{Cursor: next})
	require.NoError(t, err)
	require.NotNil(t, list.NextPage)
	assert.Equal(t, next, list.NextPage.Cursor)

	// list: initial is the first page, as an empty cursor
	db.EXPECT().ListProjects(gomock.Any(), &query.ListProjectsRequest{OrgID: 1, Limit: xdb.DefaultPageSize}).Return(&model.ProjectResult{}, nil)
	list, err = svc.ListProjects(ctx, &pb.ListProjectsRequest{Cursor: query.InitialCursor})
	require.NoError(t, err)
	assert.Nil(t, list.NextPage)

	_, err = svc.ListProjects(ctx, &pb.ListProjectsRequest{Cursor: "not a cursor"})
	assert.EqualError(t, err, "bad_request: invalid cursor")
	// the token of another list, of a key with as many values
	_, err = svc.ListProjects(ctx, &pb.ListProjectsRequest{Cursor: query.EncodeTimeCursor(xdb.Time(time.Now()), xdb.NewID(201))})
	assert.EqualError(t, err, "bad_request: invalid cursor")
	// an id beyond the bigint column
	_, err = svc.ListProjects(ctx, &pb.ListProjectsRequest{Cursor: query.EncodeNameCursor("Test", xdb.NewID(math.MaxUint64))})
	assert.EqualError(t, err, "bad_request: invalid cursor")

	// delete deactivates the project of the org of the token, and its
	// invitations go with it
	db.EXPECT().DeactivateProject(gomock.Any(), uint64(1), uint64(201)).Return(&model.Project{
		ID: xdb.NewID(201), OrgID: xdb.NewID(1), Alias: "test", Name: "Test", Status: pb.ItemStatus_Inactive,
	}, nil)
	project, err = svc.DeleteProject(ctx, &pb.DeleteProjectRequest{ProjectID: "201"})
	require.NoError(t, err)
	assert.Equal(t, pb.ItemStatus_Inactive, project.Status)
	events.requireEvent(t, wantEvent{
		Type:        pb.EventType_ProjectDeleted,
		OrgID:       1,
		ProjectID:   201,
		ReferenceID: 201,
		Title:       "Project deleted",
		Description: `project "Test" deleted`,
	})

	_, err = svc.DeleteProject(ctx, &pb.DeleteProjectRequest{ProjectID: "301"})
	assert.EqualError(t, err, "not_found: project not found")
	events.requireNone(t)
}

// TestService_GetProject_NotFound checks that the answer for an alias does not
// say why the caller gets no project: there is none, it is inactive, or the
// caller has no access to it
func TestService_GetProject_NotFound(t *testing.T) {
	t.Parallel()
	const alias = "other"
	otherProject := func(status pb.ItemStatus_Enum) *model.Project {
		return &model.Project{
			ID:     xdb.NewID(202),
			OrgID:  xdb.NewID(1),
			Alias:  alias,
			Name:   "Other",
			Status: status,
		}
	}
	projectOnly := newFakeAuthorizer(projectGrant(7, 201, pb.Role_Admin))
	// the grants are not read for a project that is refused without them
	failing := &failingAuthorizer{err: errors.New("driver: bad connection")}

	for _, tc := range []struct {
		name    string
		ctx     context.Context
		az      authctx.Authorizer
		project *model.Project
		err     error
	}{
		{name: "no such alias", ctx: testCtx("7", "1"), az: projectOnly, err: notFoundErr("project", alias)},
		{name: "no such alias, API key", ctx: apiKeyCtx("1", "201"), az: projectOnly, err: notFoundErr("project", alias)},
		{name: "no role", ctx: testCtx("7", "1"), az: projectOnly, project: otherProject(pb.ItemStatus_Active)},
		{name: "API key of another project", ctx: apiKeyCtx("1", "201"), az: projectOnly, project: otherProject(pb.ItemStatus_Active)},
		{name: "inactive", ctx: testCtx("7", "1"), az: projectOnly, project: otherProject(pb.ItemStatus_Inactive)},
		{name: "inactive, the grants fail", ctx: testCtx("42", "1"), az: failing, project: otherProject(pb.ItemStatus_Inactive)},
		{name: "inactive, API key of the org", ctx: apiKeyCtx("1", ""), az: projectOnly, project: otherProject(pb.ItemStatus_Inactive)},
	} {
		db := mocktrustycadb.NewMockOrgsDb(gomock.NewController(t))
		db.EXPECT().FindProject(gomock.Any(), uint64(1), alias).Return(tc.project, tc.err)
		svc := &Service{db: db, authorizer: tc.az}
		_, err := svc.GetProject(tc.ctx, &pb.GetProjectRequest{Alias: alias})
		assert.EqualError(t, err, "not_found: project not found", tc.name)
		assert.Equal(t, codes.NotFound, status.Code(err), tc.name)
	}
}
