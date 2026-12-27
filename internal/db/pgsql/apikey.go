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
)

// RegisterAPIKey inserts a new API key; the key and the protected secret are
// prepared by the caller
func (p *Provider) RegisterAPIKey(ctx context.Context, m *model.APIKey) (*model.APIKey, error) {
	im := *m
	if im.ID.UInt64() == 0 {
		im.ID = p.NextID()
	}
	if im.Status == pb.ItemStatus_Unknown {
		im.Status = pb.ItemStatus_Active
	}

	err := validateRow(&im)
	if err != nil {
		return nil, err
	}

	q, name := query.RegisterAPIKey()
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.APIKey](ctx, p, q,
		im.ID,
		im.OrgID,
		im.ProjectID,
		im.Key,
		im.Secret,
		im.Label,
		im.Scopes,
		im.Metadata,
		im.Status,
		im.ExpiresAt,
	)
	if err != nil {
		p.CheckErrIDConflict(ctx, err, im.ID.UInt64())
		return nil, err
	}

	return res, nil
}

// ListAPIKeys lists API keys of an org
func (p *Provider) ListAPIKeys(ctx context.Context, r *query.ListAPIKeysRequest) (*model.APIKeyResult, error) {
	qp := r.QueryParams()
	q, name := query.ListAPIKeys(qp)
	defer DbMeasureQuerySince(name, time.Now())

	var rs model.APIKeyResult
	err := xdb.ExecuteQueryWithCursor(ctx, p, apiKeyCursor, &rs, q, qp)
	if err != nil {
		return nil, err
	}
	return &rs, nil
}

// apiKeyCursor returns the cursor of the page after the row
func apiKeyCursor(last *model.APIKey) string {
	return query.EncodeTimeCursor(last.CreatedAt, last.ID)
}

// GetAPIKey returns an API key of the org by ID
func (p *Provider) GetAPIKey(ctx context.Context, orgID, id uint64) (*model.APIKey, error) {
	q, qn := query.GetAPIKey()
	defer DbMeasureQuerySince(qn, time.Now())

	res, err := xdb.QueryRow[model.APIKey](ctx, p, q, orgID, id)
	if err != nil {
		return nil, query.NotFound(err, schema.APIKeyTableInfo.Name, fmt.Sprintf("%d/%d", orgID, id))
	}

	return res, nil
}

// DeleteAPIKey deletes an API key of the org and returns the number of
// deleted rows
func (p *Provider) DeleteAPIKey(ctx context.Context, orgID, id uint64) (int64, error) {
	q, qn := query.DeleteAPIKey()
	defer DbMeasureQuerySince(qn, time.Now())

	res, err := p.ExecContext(ctx, q, orgID, id)
	if err != nil {
		return 0, errors.WithStack(err)
	}
	return res.RowsAffected()
}

// UseAPIKey counts a use of an API key of the org that is active and has not
// expired: it increments the used count, sets the used at time and returns
// the row. A key that is not there, is not active or has expired is not
// found, and nothing is counted: the caller reads the key with GetAPIKey and
// verifies it first, and this statement checks again what can have changed
// since. It locks the row and then decides by the clock of the DB at that
// moment, so a key that expires while the statement waits for the row is not
// found either (query.UseAPIKey).
func (p *Provider) UseAPIKey(ctx context.Context, orgID, id uint64) (*model.APIKey, error) {
	q, qn := query.UseAPIKey()
	defer DbMeasureQuerySince(qn, time.Now())

	res, err := xdb.QueryRow[model.APIKey](ctx, p, q, orgID, id, pb.ItemStatus_Active)
	if err != nil {
		return nil, query.NotFound(err, schema.APIKeyTableInfo.Name, fmt.Sprintf("%d/%d", orgID, id))
	}

	return res, nil
}
