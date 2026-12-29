package pgsql

import (
	"context"
	"database/sql"
	"fmt"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
)

// RegisterProject creates a project in an org
func (p *Provider) RegisterProject(ctx context.Context, m *model.Project) (*model.Project, error) {
	project := *m
	if project.ID.UInt64() == 0 {
		project.ID = p.NextID()
	}
	if project.Alias == "" {
		project.Alias = model.ProjectAliasPrefix + certutil.RandomString(28)
	}

	err := validateRow(&project)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	q, name := query.RegisterProject()
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Project](ctx, p,
		q,
		project.ID,
		project.OrgID,
		project.Alias,
		project.Name,
		project.Description,
	)
	if err != nil {
		p.CheckErrIDConflict(ctx, err, project.ID.UInt64())
		return nil, err
	}
	return res, nil
}

// UpdateProject updates a project's name, description or status
func (p *Provider) UpdateProject(ctx context.Context, req *query.UpdateProjectRequest) (*model.Project, error) {
	if req.Name == "" && req.Description == "" && req.Status == 0 {
		return nil, errors.New("no changes to update")
	}
	if len(req.Name) > 64 {
		return nil, InvalidValue(errors.Errorf("invalid name: %q", req.Name))
	}

	qp := req.QueryParams()
	q, qname := query.UpdateProject(qp)
	defer DbMeasureQuerySince(qname, time.Now())

	res, err := xdb.QueryRow[model.Project](ctx, p, q, qp.Args()...)
	if err != nil {
		return nil, query.NotFound(err, schema.ProjectTableInfo.Name, req.ID)
	}
	return res, nil
}

// DeactivateProject sets the status of a project of the org Inactive and
// deletes its pending invitations, in one transaction: an invitation ends
// with its project. A project of another org is not found, and nothing
// changes.
func (p *Provider) DeactivateProject(ctx context.Context, orgID, id uint64) (*model.Project, error) {
	tx, err := p.BeginTx(ctx, nil)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	defer func() {
		err := tx.Close()
		if err != nil {
			logger.ContextKV(ctx, xlog.ERROR, "reason", "close", "err", err.Error())
		}
	}()

	txProvider := tx.(*Provider)
	res, err := txProvider.UpdateProject(ctx, &query.UpdateProjectRequest{
		ID:     id,
		Status: pb.ItemStatus_Inactive,
	})
	if err != nil {
		return nil, err
	}
	if res.OrgID.UInt64() != orgID {
		// the update is rolled back
		return nil, query.NotFound(sql.ErrNoRows, schema.ProjectTableInfo.Name, id)
	}
	_, err = txProvider.DeleteInvite(ctx, &query.DeleteInviteRequest{
		OrgID:     orgID,
		ProjectID: id,
	})
	if err != nil {
		return nil, errors.WithMessage(err, "unable to delete the invitations of the project")
	}

	err = tx.Commit()
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return res, nil
}

// GetProject returns Project by ID
func (p *Provider) GetProject(ctx context.Context, id uint64) (*model.Project, error) {
	q, name := query.GetRowByID(&schema.ProjectTableInfo, id)
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Project](ctx, p, q, id)
	if err != nil {
		return nil, query.NotFound(err, schema.ProjectTableInfo.Name, id)
	}
	return res, nil
}

// FindProject returns Project by org and alias
func (p *Provider) FindProject(ctx context.Context, orgID uint64, alias string) (*model.Project, error) {
	q, name := query.GetProjectByAlias()
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Project](ctx, p, q, orgID, alias)
	if err != nil {
		return nil, query.NotFound(err, schema.ProjectTableInfo.Name, fmt.Sprintf("%d/%s", orgID, alias))
	}
	return res, nil
}

// ListProjects lists projects of an org by name
func (p *Provider) ListProjects(ctx context.Context, req *query.ListProjectsRequest) (*model.ProjectResult, error) {
	qp := req.QueryParams()
	q, name := query.ListProjects(qp)
	defer DbMeasureQuerySince(name, time.Now())

	var rs model.ProjectResult
	err := xdb.ExecuteQueryWithCursor(ctx, p, projectCursor, &rs, q, qp)
	if err != nil {
		return nil, err
	}
	return &rs, nil
}

// projectCursor returns the cursor of the page after the row
func projectCursor(last *model.Project) string {
	return query.EncodeNameCursor(last.Name, last.ID)
}
