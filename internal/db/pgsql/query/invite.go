package query

import (
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xdb/xsql"
)

// CreateInvite returns SQL query to create or update an invite at its scope
func CreateInvite(args ...any) (string, string) {
	const key = "CreateInvite"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.InviteTableInfo.
			InsertInto().
			Clause(`ON CONFLICT ON CONSTRAINT unique_invite_org_project_email DO UPDATE SET 
	inviter_id = EXCLUDED.inviter_id, 
	role = EXCLUDED.role, 
	expires_at = EXCLUDED.expires_at`).
			Returning(schema.InviteTableInfo.AllColumns())
		q.NewRow().
			Set(schema.Invite.ID.Name, nil).
			Set(schema.Invite.OrgID.Name, nil).
			Set(schema.Invite.ProjectID.Name, nil).
			Set(schema.Invite.InviterID.Name, nil).
			Set(schema.Invite.Email.Name, nil).
			Set(schema.Invite.Role.Name, nil).
			SetExpr(schema.Invite.CreatedAt.Name, exprNow).
			Set(schema.Invite.ExpiresAt.Name, nil)
		return q
	})
}

// LockInviteOrg returns the statement that holds, until its transaction ends,
// a share lock of the row of an org that is not deleted, and returns no row
// for any other: its parameters are the ID of the org and the Inactive status.
// The deletion of the org changes that row, so it waits for the invitation
// that holds the lock, and an invitation that comes second finds the org
// deleted.
func LockInviteOrg() string {
	return "SELECT " + schema.Org.ID.Name +
		" FROM " + schema.OrgTableInfo.SchemaName +
		" WHERE " + schema.Org.ID.Name + " = $1" +
		" AND " + schema.Org.Status.Name + " <> $2 FOR SHARE"
}

// LockInviteProject is LockInviteOrg for the project of an invitation: the
// row of an Active project of the org. Its parameters are the IDs of the org
// and of the project, and the Active status.
func LockInviteProject() string {
	return "SELECT " + schema.Project.ID.Name +
		" FROM " + schema.ProjectTableInfo.SchemaName +
		" WHERE " + schema.Project.OrgID.Name + " = $1" +
		" AND " + schema.Project.ID.Name + " = $2" +
		" AND " + schema.Project.Status.Name + " = $3 FOR SHARE"
}

// GetInviteRequest defines request to get an invite by org, scope and email.
// ProjectID 0 is the Org scope invite.
type GetInviteRequest struct {
	OrgID     uint64
	ProjectID uint64
	Email     string
}

// QueryParams returns the query params builder
func (r *GetInviteRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("GetInvite")
	b.Set(schema.Invite.OrgID.Position, r.OrgID)
	b.Set(schema.Invite.Email.Position, r.Email)
	setProjectScope(b, schema.Invite.ProjectID.Position, r.ProjectID, pb.Scope_Org)
	return b
}

// GetInvite returns SQL query to get an invite by org, scope and email
func GetInvite(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.InviteTableInfo.
			Select().
			Where(schema.Invite.OrgID.Name+" = ?", nil).
			Where(schema.Invite.Email.Name+" = ?", nil)
		whereProjectScope(q, p, schema.Invite.ProjectID.Position)
		return q
	})
}

// GetOrgInvites returns SQL query to list invites of all scopes for an org
func GetOrgInvites(args ...any) (string, string) {
	const key = "GetOrgInvites"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.InviteTableInfo.
			Select().
			Where(schema.Invite.OrgID.Name+" = ?", nil)
	})
}

// inviteNotExpired is the condition of an invite that is still pending: it
// has no expiry, or its expiry is after the time of the DB. GetUserInvites
// and IsEmailAdmitted share it, so that an invite admits its address for as
// long as it can be accepted.
var inviteNotExpired = "(" + schema.Invite.ExpiresAt.Name + " IS NULL OR " +
	schema.Invite.ExpiresAt.Name + " > " + exprNow + ")"

// GetUserInvites returns SQL query to list the pending, not expired invites
// for a user's email
func GetUserInvites(args ...any) (string, string) {
	const key = "GetUserInvites"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.InviteTableInfo.
			Select().
			Where(schema.Invite.Email.Name+" = ?", nil).
			Where(inviteNotExpired)
	})
}

// TakeInvite returns SQL query to delete an invite by ID and return the
// deleted row, so that an acceptance grants the invite it deletes
func TakeInvite(args ...any) (string, string) {
	const key = "TakeInvite"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.InviteTableInfo.
			DeleteFrom().
			Where(schema.Invite.ID.Name+" = ?", nil).
			Returning(schema.InviteTableInfo.AllColumns())
	})
}

// DeleteInviteRequest defines request to delete invites.
// ProjectID deletes the Project scope invite of the project;
// Scope Org deletes the Org scope invite only;
// otherwise invites of all scopes matching OrgID and Email are deleted.
type DeleteInviteRequest struct {
	OrgID     uint64
	ProjectID uint64
	Email     string
	Scope     pb.Scope_Enum
}

// QueryParams returns the query params builder
func (r *DeleteInviteRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("DeleteInvite")
	if r.OrgID != 0 {
		b.Set(schema.Invite.OrgID.Position, r.OrgID)
	}
	if r.Email != "" {
		b.Set(schema.Invite.Email.Position, r.Email)
	}
	setProjectScope(b, schema.Invite.ProjectID.Position, r.ProjectID, r.Scope)
	return b
}

// DeleteInvite returns SQL query to delete the invites of the request and
// return the deleted rows, so that the caller knows which invites it ended
func DeleteInvite(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()

	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.InviteTableInfo.
			DeleteFrom().
			Returning(schema.InviteTableInfo.AllColumns())

		if p.IsSet(schema.Invite.OrgID.Position) {
			q.Where(schema.Invite.OrgID.Name+" = ?", nil)
		}
		if p.IsSet(schema.Invite.Email.Position) {
			q.Where(schema.Invite.Email.Name+" = ?", nil)
		}
		whereProjectScope(q, p, schema.Invite.ProjectID.Position)
		return q
	})
}
