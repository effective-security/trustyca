package pgsql

import (
	"context"
	"database/sql"
	"fmt"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
)

// DefaultInviteExpiry is the validity of an invite when the caller does not
// set ExpiresAt
const DefaultInviteExpiry = 14 * 24 * time.Hour

// ErrInviteRole is returned by CreateInvite when the scope has a pending
// invite of the address with a role that is not one of those the caller may
// take away
var ErrInviteRole = errors.New("the role of the pending invite is not one the caller may take away")

// CreateInvite creates or updates an invite for a user to join an org
// (empty ProjectID) or a project. An org that is deleted, and a project that
// is not an Active one of the org, is not found, and nothing is created: the
// invitation holds a share lock of the rows of its org and of its project
// until it is stored (query.LockInviteOrg), so the deletion of either, which
// removes the pending invitations in its transaction (DeactivateOrg,
// DeactivateProject), comes before it or after it, and no invitation outlives
// its scope.
//
// replaces are the roles of a pending invite of the address there that the new
// one may take the place of: any other stays as it is, with ErrInviteRole. The
// statement that writes the invite has the condition, so it holds for the invite
// that is there then. An expired one is always replaced, and nil is no limit.
func (p *Provider) CreateInvite(ctx context.Context, invite *model.Invite, replaces []pb.Role_Enum) (*model.Invite, error) {
	id := invite.ID
	if id.UInt64() == 0 {
		id = p.NextID()
	}

	inv := *invite
	inv.Email = strings.ToLower(inv.Email)
	if inv.ExpiresAt.IsZero() {
		inv.ExpiresAt = xdb.Time(time.Now().Add(DefaultInviteExpiry))
	}

	err := validateRow(&inv)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	q, name := query.CreateInvite()
	defer DbMeasureQuerySince(name, time.Now())

	return withAuthorityWrite(ctx, p, func(tx *Provider) (*model.Invite, error) {
		orgID, projectID := inv.OrgID.UInt64(), inv.ProjectID.UInt64()
		var locked uint64
		err := tx.QueryRowContext(ctx, query.LockInviteOrg(), orgID, pb.ItemStatus_Inactive).Scan(&locked)
		if err != nil {
			return nil, query.NotFound(err, schema.OrgTableInfo.Name, orgID)
		}
		if projectID != 0 {
			err = tx.QueryRowContext(ctx, query.LockInviteProject(), orgID, projectID, pb.ItemStatus_Active).Scan(&locked)
			if err != nil {
				return nil, query.NotFound(err, schema.ProjectTableInfo.Name, projectID)
			}
		}
		res, err := xdb.QueryRow[model.Invite](ctx, tx,
			q,
			id.UInt64(),
			inv.OrgID,
			inv.ProjectID,
			inv.InviterID,
			inv.Email,
			inv.Role,
			inv.ExpiresAt,
			query.InviteRoles(replaces),
		)
		if err != nil {
			if errors.Is(err, sql.ErrNoRows) {
				return nil, errors.WithStack(ErrInviteRole)
			}
			p.CheckErrIDConflict(ctx, err, id.UInt64())
			return nil, err
		}
		return res, nil
	})
}

// GetInvite returns an invite by ID
func (p *Provider) GetInvite(ctx context.Context, id uint64) (*model.Invite, error) {
	q, name := query.GetRowByID(&schema.InviteTableInfo)
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Invite](ctx, p, q, id)
	if err != nil {
		return nil, query.NotFound(err, schema.InviteTableInfo.Name, id)
	}
	return res, nil
}

// GetInviteByOrgAndEmail returns an invite by org, scope and email.
// projectID 0 returns the Org scope invite.
func (p *Provider) GetInviteByOrgAndEmail(ctx context.Context, orgID, projectID uint64, email string) (*model.Invite, error) {
	req := &query.GetInviteRequest{
		OrgID:     orgID,
		ProjectID: projectID,
		Email:     strings.ToLower(email),
	}
	qp := req.QueryParams()
	q, name := query.GetInvite(qp)
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Invite](ctx, p, q, qp.Args()...)
	if err != nil {
		return nil, query.NotFound(err, schema.InviteTableInfo.Name, fmt.Sprintf("%d/%d/%s", orgID, projectID, req.Email))
	}
	return res, nil
}

// GetOrgInvites returns invites of all scopes for an org
func (p *Provider) GetOrgInvites(ctx context.Context, orgID uint64) (model.InviteSlice, error) {
	q, name := query.GetOrgInvites()
	defer DbMeasureQuerySince(name, time.Now())

	var rs model.InviteResult
	err := xdb.ExecuteQuery(ctx, p.DB(), &rs, q, orgID)
	if err != nil {
		return nil, err
	}
	return rs.Rows, nil
}

// GetUserInvites returns invites for a user's email
func (p *Provider) GetUserInvites(ctx context.Context, email string) (model.InviteSlice, error) {
	q, name := query.GetUserInvites()
	defer DbMeasureQuerySince(name, time.Now())

	email = strings.ToLower(email)
	var rs model.InviteResult
	err := xdb.ExecuteQuery(ctx, p.DB(), &rs, q, email)
	if err != nil {
		return nil, err
	}
	return rs.Rows, nil
}

// DeleteInviteByID deletes an invite by ID
func (p *Provider) DeleteInviteByID(ctx context.Context, id uint64) (int64, error) {
	q, name := query.DeleteRowByID(&schema.InviteTableInfo)
	defer DbMeasureQuerySince(name, time.Now())

	res, err := p.ExecContext(ctx, q, id)
	if err != nil {
		return 0, errors.WithStack(err)
	}
	return res.RowsAffected()
}

// DeleteInvite deletes invites at the requested scope and returns the
// deleted rows; the result is empty, without an error, when none matched. The
// statement has the roles of the request as a condition, so it leaves an invite
// that got another role after the caller read it.
func (p *Provider) DeleteInvite(ctx context.Context, r *query.DeleteInviteRequest) (model.InviteSlice, error) {
	if r.OrgID == 0 && r.Email == "" {
		return nil, errors.New("orgID or email is required")
	}
	req := *r
	req.Email = strings.ToLower(req.Email)
	qp := req.QueryParams()
	q, name := query.DeleteInvite(qp)
	defer DbMeasureQuerySince(name, time.Now())

	var rs model.InviteResult
	err := xdb.ExecuteQuery(ctx, p.DB(), &rs, q, qp.Args()...)
	if err != nil {
		return nil, err
	}
	return rs.Rows, nil
}

// AcceptInvite accepts an invite for a user, adds the user as a member at
// the invite's scope with the invited role, and removes the invite.
func (p *Provider) AcceptInvite(ctx context.Context, inviteID, userID uint64) (*model.Membership, error) {
	defer DbMeasureSince(time.Now())

	user, err := p.GetUser(ctx, userID)
	if err != nil {
		return nil, err
	}
	return p.acceptInvite(ctx, inviteID, user)
}

// acceptInvite deletes the invite and adds its grant in one transaction.
// The grant is made from the row the delete returns, the invite as it is
// then (a re-invite updates the row in place), so an invite that was
// withdrawn or accepted after the caller read it is not found and grants
// nothing; an invite of another email or an expired one rolls back.
func (p *Provider) acceptInvite(ctx context.Context, inviteID uint64, user *model.User) (*model.Membership, error) {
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
	invite, err := txProvider.takeInvite(ctx, inviteID)
	if err != nil {
		return nil, err
	}
	if !strings.EqualFold(user.Email, invite.Email) {
		return nil, errors.Errorf("invite email does not match user email")
	}
	if invite.IsExpired(time.Now()) {
		return nil, errors.Errorf("invite expired")
	}

	membership, err := txProvider.AddMember(ctx, &model.Membership{
		OrgID:     invite.OrgID,
		ProjectID: invite.ProjectID,
		UserID:    user.ID,
		Role:      invite.Role,
	})
	if err != nil {
		return nil, errors.WithMessage(err, "unable to add member")
	}

	err = tx.Commit()
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return membership, nil
}

// takeInvite deletes an invite by ID and returns the deleted row; the
// delete locks the row until the transaction ends
func (p *Provider) takeInvite(ctx context.Context, id uint64) (*model.Invite, error) {
	q, name := query.TakeInvite()
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Invite](ctx, p, q, id)
	if err != nil {
		return nil, query.NotFound(err, schema.InviteTableInfo.Name, id)
	}
	return res, nil
}

// AcceptInvites moves the pending invites for a user's email to grants at
// the invites' scopes, and returns the grants it created. Each invite is
// accepted in a transaction of its own: an invite whose grant fails is
// logged, stays pending and is not returned, and one withdrawn since the
// list is not found and grants nothing.
func (p *Provider) AcceptInvites(ctx context.Context, user *model.User) (model.MembershipSlice, error) {
	invites, err := p.GetUserInvites(ctx, user.Email)
	if err != nil {
		return nil, err
	}
	logger.ContextKV(ctx, xlog.TRACE,
		"user_id", user.ID,
		"email", user.Email,
		"invites", len(invites))

	accepted := make(model.MembershipSlice, 0, len(invites))
	for _, inv := range invites {
		m, err := p.acceptInvite(ctx, inv.ID.UInt64(), user)
		if err != nil {
			logger.ContextKV(ctx, xlog.ERROR, "role", inv.Role, "user", user.ID.UnderscoreString(), "err", err.Error())
			continue
		}
		accepted = append(accepted, m)
	}
	return accepted, nil
}
