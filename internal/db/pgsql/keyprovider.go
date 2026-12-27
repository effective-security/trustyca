package pgsql

import (
	"context"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
)

// UniqueKeyProviderName is the name of a key provider in its org
const UniqueKeyProviderName = "unique_key_provider_org_name"

var (
	// ErrKeyProviderChanged is returned by UpdateKeyProvider when the row, the
	// last check of its role, or the issuer whose key proved the credentials
	// is not the one the credentials were checked against
	ErrKeyProviderChanged = errors.New("the key provider changed")
	// ErrKeyProviderInUse is returned by DeleteKeyProvider when an issuer
	// that is not Destroyed names the key provider
	ErrKeyProviderInUse = errors.New("the key provider has the key of an issuer")
	// ErrTooManyKeyProviders is returned by RegisterKeyProvider when the org
	// has model.MaxKeyProviders of them
	ErrTooManyKeyProviders = errors.New("the org has the most key providers it can have")
)

// withKeyProviderWrite runs a change of the key providers of an org with the
// org locked for itself. An authority operation holds the same lock shared
// (WithAuthorityTx), so no issuer is registered under a key provider while
// it changes.
func withKeyProviderWrite[T any](ctx context.Context, p *Provider, orgID uint64, write func(*Provider) (T, error)) (T, error) {
	var zero T
	if err := query.CheckOrg(orgID); err != nil {
		return zero, err
	}
	return withAuthorityWrite(ctx, p, func(tx *Provider) (T, error) {
		var id uint64
		err := tx.QueryRowContext(ctx, query.LockAuthorityPolicy(true), orgID).Scan(&id)
		if err != nil {
			return zero, errors.WithMessage(err, "unable to lock the org")
		}
		return write(tx)
	})
}

// RegisterKeyProvider inserts a key provider of an org. The name is unique in
// the org (UniqueKeyProviderName), and an org has at most
// model.MaxKeyProviders of them (ErrTooManyKeyProviders).
func (p *Provider) RegisterKeyProvider(ctx context.Context, m *model.KeyProvider) (*model.KeyProvider, error) {
	im := *m
	if im.ID.IsZero() {
		im.ID = p.NextID()
	}
	err := validateRow(&im)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	q, name := query.RegisterKeyProvider()
	defer DbMeasureQuerySince(name, time.Now())

	return withKeyProviderWrite(ctx, p, im.OrgID.UInt64(), func(tx *Provider) (*model.KeyProvider, error) {
		rows, err := tx.GetOrgKeyProviders(ctx, im.OrgID.UInt64())
		if err != nil {
			return nil, err
		}
		if len(rows) >= model.MaxKeyProviders {
			return nil, errors.WithStack(ErrTooManyKeyProviders)
		}
		res, err := xdb.QueryRow[model.KeyProvider](ctx, tx, q,
			im.ID,
			im.OrgID,
			im.Name,
			im.Description,
			im.Cloud,
			im.Status,
			im.Types,
			im.Config,
			im.ExternalID,
			im.Credentials,
			im.VerifiedAt,
		)
		if err != nil {
			tx.CheckErrIDConflict(ctx, err, im.ID.UInt64())
			return nil, err
		}
		return res, nil
	})
}

// GetKeyProvider returns a key provider of the org; one of another org is not
// found
func (p *Provider) GetKeyProvider(ctx context.Context, orgID, id uint64) (*model.KeyProvider, error) {
	if err := query.CheckOrg(orgID); err != nil {
		return nil, err
	}
	q, name := query.GetKeyProvider()
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.KeyProvider](ctx, p, q, id, orgID)
	if err != nil {
		return nil, xdb.CheckNotFoundError(err, schema.KeyProviderTableInfo.Name, id)
	}
	return res, nil
}

// GetOrgKeyProviders returns the key providers of the org, oldest first: at
// most model.MaxKeyProviders
func (p *Provider) GetOrgKeyProviders(ctx context.Context, orgID uint64) (model.KeyProviderSlice, error) {
	if err := query.CheckOrg(orgID); err != nil {
		return nil, err
	}
	q, name := query.GetOrgKeyProviders()
	defer DbMeasureQuerySince(name, time.Now())

	rows, err := xdb.ExecuteListQuery[model.KeyProvider](ctx, p, q, orgID)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return rows, nil
}

// GetKeyProviderIssuer returns the issuer of the org whose key proves that
// credentials reach the account of the key provider: the newest Active one
// that names the provider, else the newest one that is not Destroyed; not
// found when there is none
func (p *Provider) GetKeyProviderIssuer(ctx context.Context, orgID, id uint64) (*model.Issuer, error) {
	if err := query.CheckOrg(orgID); err != nil {
		return nil, err
	}
	q, name := query.GetKeyProviderIssuer()
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Issuer](ctx, p, q, orgID, id, 1)
	if err != nil {
		return nil, xdb.CheckNotFoundError(err, schema.IssuerTableInfo.Name, id)
	}
	return res, nil
}

// UpdateKeyProvider stores the verified credentials of a key provider and
// makes it Active. It fails with ErrKeyProviderChanged when the row or the
// issuer of the request is not the current one, or when the role was checked
// since: the credentials were not checked against what is there now.
func (p *Provider) UpdateKeyProvider(ctx context.Context, req *query.UpdateKeyProviderRequest) (*model.KeyProvider, error) {
	err := xdb.Validate(req)
	if err != nil {
		return nil, err
	}
	q, name := query.UpdateKeyProvider()
	defer DbMeasureQuerySince(name, time.Now())

	return withKeyProviderWrite(ctx, p, req.OrgID, func(tx *Provider) (*model.KeyProvider, error) {
		// not found is another answer than changed
		_, err := tx.GetKeyProvider(ctx, req.OrgID, req.ID)
		if err != nil {
			return nil, err
		}
		issuerID, err := tx.keyProviderIssuerID(ctx, req.OrgID, req.ID)
		if err != nil {
			return nil, err
		}
		if issuerID != req.IssuerID {
			return nil, errors.WithStack(ErrKeyProviderChanged)
		}
		res, err := xdb.QueryRow[model.KeyProvider](ctx, tx, q,
			req.Config,
			req.Credentials,
			pb.KeyProviderStatus_Active,
			req.ID,
			req.OrgID,
			req.Version,
			req.LastCheckedAt,
		)
		if err != nil {
			if query.IsNotFound(err) {
				return nil, errors.WithStack(ErrKeyProviderChanged)
			}
			return nil, err
		}
		// the row as it is stored: the service checked the credentials
		err = xdb.Validate(res)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		return res, nil
	})
}

// keyProviderIssuerID returns the ID of the issuer of GetKeyProviderIssuer,
// zero when there is none
func (p *Provider) keyProviderIssuerID(ctx context.Context, orgID, id uint64) (uint64, error) {
	issuer, err := p.GetKeyProviderIssuer(ctx, orgID, id)
	if err != nil {
		if query.IsNotFound(err) {
			return 0, nil
		}
		return 0, err
	}
	return issuer.ID.UInt64(), nil
}

// ListRoleKeyProviders returns a page of the Active key providers of every
// org whose credentials are a role, newest first
func (p *Provider) ListRoleKeyProviders(ctx context.Context, req *query.ListRoleKeyProvidersRequest) (*model.KeyProviderResult, error) {
	qp := req.QueryParams()
	q, name := query.ListRoleKeyProviders(qp)
	defer DbMeasureQuerySince(name, time.Now())

	var rs model.KeyProviderResult
	err := xdb.ExecuteQueryWithCursor(ctx, p, keyProviderCursor, &rs, q, qp)
	if err != nil {
		return nil, err
	}
	return &rs, nil
}

// keyProviderCursor returns the cursor of the page after a key provider
func keyProviderCursor(last *model.KeyProvider) string {
	return query.EncodeCursor(last.ID)
}

// SetKeyProviderCheck stores the result of a repeated check of the role of a
// key provider, and the event that tells the org of it when there is one, in
// one transaction. It returns false, and stores nothing, when the row is not
// the one that was checked: its credentials were verified again, it was
// deleted, or another check of it was stored since. So of the callers that
// check one row at once, one records the event.
func (p *Provider) SetKeyProviderCheck(ctx context.Context, req *query.SetKeyProviderCheckRequest, evt *model.Event) (bool, error) {
	err := xdb.Validate(req)
	if err != nil {
		return false, err
	}
	q, name := query.SetKeyProviderCheck()
	defer DbMeasureQuerySince(name, time.Now())

	return withKeyProviderWrite(ctx, p, req.OrgID, func(tx *Provider) (bool, error) {
		res, err := tx.ExecContext(ctx, q, req.Result, req.ID, req.OrgID, req.Version, req.LastCheckedAt)
		if err != nil {
			return false, errors.WithMessage(err, "unable to store the check of the key provider")
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, errors.WithStack(err)
		}
		if n == 0 {
			return false, nil
		}
		if evt != nil {
			_, err = tx.CreateEvent(ctx, evt)
			if err != nil {
				return false, errors.WithMessage(err, "unable to record event")
			}
		}
		return true, nil
	})
}

// DeleteKeyProvider deletes a key provider of the org with its credentials,
// and returns its row. It fails with ErrKeyProviderInUse while an issuer that
// is not Destroyed names it; the Destroyed ones stop naming it in the same
// transaction.
func (p *Provider) DeleteKeyProvider(ctx context.Context, orgID, id uint64) (*model.KeyProvider, error) {
	q, name := query.DeleteKeyProvider()
	defer DbMeasureQuerySince(name, time.Now())

	return withKeyProviderWrite(ctx, p, orgID, func(tx *Provider) (*model.KeyProvider, error) {
		issuerID, err := tx.keyProviderIssuerID(ctx, orgID, id)
		if err != nil {
			return nil, err
		}
		if issuerID != 0 {
			return nil, errors.WithStack(ErrKeyProviderInUse)
		}
		clear, _ := query.ClearKeyProviderID()
		_, err = tx.ExecContext(ctx, clear, orgID, id)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		res, err := xdb.QueryRow[model.KeyProvider](ctx, tx, q, id, orgID)
		if err != nil {
			return nil, xdb.CheckNotFoundError(err, schema.KeyProviderTableInfo.Name, id)
		}
		return res, nil
	})
}
