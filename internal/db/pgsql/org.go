package pgsql

import (
	"context"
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

// RegisterOrg registers a new org and, when ownerID is set, its Owner in one
// transaction: an org is never left without its Owner
func (p *Provider) RegisterOrg(ctx context.Context, m *model.Org, ownerID uint64) (*model.Org, error) {
	org := *m
	if org.ID.UInt64() == 0 {
		org.ID = p.NextID()
	}
	if org.Alias == "" {
		org.Alias = "cp_" + certutil.RandomString(29)
	}

	err := validateRow(&org)
	if err != nil {
		return nil, errors.WithStack(err)
	}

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

	q, name := query.RegisterOrg()
	defer DbMeasureQuerySince(name, time.Now())

	txProvider := tx.(*Provider)
	res, err := xdb.QueryRow[model.Org](ctx, txProvider,
		q,
		org.ID,
		org.Alias,
		org.Name,
		org.Description,
	)
	if err != nil {
		p.CheckErrIDConflict(ctx, err, org.ID.UInt64())
		return nil, err
	}

	if ownerID != 0 {
		_, err = txProvider.AddMember(ctx, &model.Membership{
			OrgID:  res.ID,
			UserID: xdb.NewID(ownerID),
			Role:   pb.Role_Owner,
		})
		if err != nil {
			return nil, errors.WithMessage(err, "unable to add owner")
		}
	}

	err = tx.Commit()
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return res, nil
}

// UpdateOrg updates an org's name and description
func (p *Provider) UpdateOrg(ctx context.Context, req *query.UpdateOrgRequest) (*model.Org, error) {
	if req.Name == "" && req.Description == "" && req.Status == pb.ItemStatus_Unknown {
		return nil, errors.New("no changes to update")
	}
	if req.Name != "" && len(req.Name) > 64 {
		return nil, InvalidValue(errors.Errorf("invalid name: %q", req.Name))
	}

	qp := req.QueryParams()
	q, qname := query.UpdateOrg(qp)
	defer DbMeasureQuerySince(qname, time.Now())

	res, err := xdb.QueryRow[model.Org](ctx, p, q, qp.Args()...)
	if err != nil {
		return nil, query.NotFound(err, schema.OrgTableInfo.Name, req.ID)
	}
	return res, nil
}

// ListOrgs lists orgs by name
func (p *Provider) ListOrgs(ctx context.Context, req *query.ListOrgsRequest) (*model.OrgResult, error) {
	qp := req.QueryParams()
	q, name := query.ListOrgs(qp)
	defer DbMeasureQuerySince(name, time.Now())

	var rs model.OrgResult
	err := xdb.ExecuteQueryWithCursor(ctx, p, orgCursor, &rs, q, qp)
	if err != nil {
		return nil, err
	}
	return &rs, nil
}

// orgCursor returns the cursor of the page after the row
func orgCursor(last *model.Org) string {
	return query.EncodeNameCursor(last.Name, last.ID)
}

// GetOrg returns Org by ID
func (p *Provider) GetOrg(ctx context.Context, id uint64) (*model.Org, error) {
	q, name := query.GetRowByID(&schema.OrgTableInfo, id)
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Org](ctx, p, q, id)
	if err != nil {
		return nil, query.NotFound(err, schema.OrgTableInfo.Name, id)
	}
	return res, nil
}

// FindOrg returns Org by alias
func (p *Provider) FindOrg(ctx context.Context, alias string) (*model.Org, error) {
	q, name := query.GetRowByColumn(&schema.OrgTableInfo, schema.Org.Alias.Name)
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Org](ctx, p, q, alias)
	if err != nil {
		return nil, query.NotFound(err, schema.OrgTableInfo.Name, alias)
	}
	return res, nil
}

// GetUserOrgs gets the orgs for a user
func (p *Provider) GetUserOrgs(ctx context.Context, userID uint64) (model.OrgSlice, error) {
	q, name := query.GetUserOrgs(userID)
	defer DbMeasureQuerySince(name, time.Now())

	var rs model.OrgResult
	err := xdb.ExecuteQuery(ctx, p.DB(), &rs, q, userID)
	if err != nil {
		return nil, err
	}
	// a user with an org-wide grant and project grants in the same org
	// produces one row per grant; return each org once
	seen := map[uint64]bool{}
	orgs := make(model.OrgSlice, 0, len(rs.Rows))
	for _, o := range rs.Rows {
		if !seen[o.ID.UInt64()] {
			seen[o.ID.UInt64()] = true
			orgs = append(orgs, o)
		}
	}
	return orgs, nil
}

// DeactivateOrg sets the status of an org Inactive and deletes the pending
// invitations of the org and of its projects, in one transaction: an
// invitation ends with its org, so it admits no address to a login and joins
// nobody to an org that was deleted.
func (p *Provider) DeactivateOrg(ctx context.Context, id uint64) (*model.Org, error) {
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
	res, err := txProvider.UpdateOrg(ctx, &query.UpdateOrgRequest{
		ID:     id,
		Status: pb.ItemStatus_Inactive,
	})
	if err != nil {
		return nil, err
	}
	// of every scope: the org and its projects
	_, err = txProvider.DeleteInvite(ctx, &query.DeleteInviteRequest{OrgID: id})
	if err != nil {
		return nil, errors.WithMessage(err, "unable to delete the invitations of the org")
	}

	err = tx.Commit()
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return res, nil
}

// DeleteOrg deletes an org and all its members
func (p *Provider) DeleteOrg(ctx context.Context, id uint64) (map[string]int64, error) {
	defer DbMeasureSince(time.Now())
	counts := map[string]int64{}

	tables := []string{
		schema.EventTableInfo.SchemaName,
		schema.InviteTableInfo.SchemaName,
		schema.MembershipTableInfo.SchemaName,
		schema.ProjectTableInfo.SchemaName,
	}
	for _, table := range tables {
		res, err := p.ExecContext(ctx, fmt.Sprintf("DELETE FROM %s WHERE org_id=$1;", table), id)
		if err != nil {
			return counts, errors.WithStack(err)
		}
		rows, err := res.RowsAffected()
		if err != nil {
			return counts, errors.WithStack(err)
		}
		counts[table] = rows
	}

	res, err := p.ExecContext(ctx, fmt.Sprintf("DELETE FROM %s WHERE id=$1;", schema.OrgTableInfo.Name), id)
	if err != nil {
		return counts, errors.WithStack(err)
	}
	rows, err := res.RowsAffected()
	if err != nil {
		return counts, errors.WithStack(err)
	}
	counts[schema.OrgTableInfo.Name] = rows
	return counts, nil
}
