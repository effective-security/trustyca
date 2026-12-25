package query

import (
	"strconv"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xdb/xsql"
)

// SQL literals the key provider queries compare with
var (
	activeStatus    = strconv.Itoa(int(pb.IssuerStatus_Active))
	destroyedStatus = strconv.Itoa(int(pb.IssuerStatus_Destroyed))
	// activeKeyProvider is the status of a verified key provider
	activeKeyProvider = strconv.Itoa(int(pb.KeyProviderStatus_Active))
	// uncheckedRole is the result of a check that was not repeated since the
	// credentials were verified
	uncheckedRole = strconv.Itoa(int(pb.KeyProviderCheck_Unknown))
)

// hasRole is the filter of the key providers whose credentials are a role:
// model.KeyProviderConfig.RoleARN
const hasRole = "config ->> 'role_arn' <> ''"

// exprNextVersion is an updated_at that is later than the one of the row,
// also when two changes are in the same millisecond: it is the version of
// a key provider
const exprNextVersion = "GREATEST(Now(), updated_at + INTERVAL '1 millisecond')"

// exprNextCheck is the time of a check that is later than the one of the
// last check, if there was one: GREATEST leaves a NULL out
const exprNextCheck = "GREATEST(Now(), checked_at + INTERVAL '1 millisecond')"

// RegisterKeyProvider returns SQL query to insert a key provider of an org
func RegisterKeyProvider(args ...any) (string, string) {
	const key = "RegisterKeyProvider"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.KeyProviderTableInfo.
			InsertInto().
			Returning(schema.KeyProviderTableInfo.AllColumns())
		q.NewRow().
			Set(schema.KeyProvider.ID.Name, nil).
			Set(schema.KeyProvider.OrgID.Name, nil).
			Set(schema.KeyProvider.Name.Name, nil).
			Set(schema.KeyProvider.Description.Name, nil).
			Set(schema.KeyProvider.Cloud.Name, nil).
			Set(schema.KeyProvider.Status.Name, nil).
			Set(schema.KeyProvider.Types.Name, nil).
			Set(schema.KeyProvider.Config.Name, nil).
			Set(schema.KeyProvider.ExternalID.Name, nil).
			Set(schema.KeyProvider.Credentials.Name, nil).
			Set(schema.KeyProvider.VerifiedAt.Name, nil).
			SetExpr(schema.KeyProvider.CreatedAt.Name, exprNow).
			SetExpr(schema.KeyProvider.UpdatedAt.Name, exprNow)
		return q
	})
}

// GetKeyProvider returns SQL query to get a key provider of an org. The
// arguments are the ID and the org.
func GetKeyProvider(args ...any) (string, string) {
	const key = "GetKeyProvider"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.KeyProviderTableInfo.
			Select().
			Where(schema.KeyProvider.ID.Name+" = ?", nil).
			Where(orgIsExpr, nil)
	})
}

// GetOrgKeyProviders returns SQL query to get the key providers of an org,
// oldest first. The argument is the org.
func GetOrgKeyProviders(args ...any) (string, string) {
	const key = "GetOrgKeyProviders"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.KeyProviderTableInfo.
			Select().
			Where(orgIsExpr, nil).
			OrderBy(schema.KeyProvider.ID.Name)
	})
}

// GetKeyProviderIssuer returns SQL query to get the issuer whose key proves
// that credentials reach the account of a key provider: the newest Active
// one, else the newest one that is not Destroyed. The arguments are the
// org, the key provider and the limit of one row.
func GetKeyProviderIssuer(args ...any) (string, string) {
	const key = "GetKeyProviderIssuer"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.IssuerTableInfo.
			Select().
			Where(orgIsExpr, nil).
			Where(schema.Issuer.KeyProviderID.Name+" = ?", nil).
			Where(schema.Issuer.Status.Name+" <> "+destroyedStatus).
			OrderBy("("+schema.Issuer.Status.Name+" = "+activeStatus+") DESC", schema.Issuer.ID.Name+" DESC").
			Limit(nil)
	})
}

// ClearKeyProviderID returns SQL query to clear the key provider of the
// Destroyed issuers that name it. The arguments are the org and the key
// provider.
func ClearKeyProviderID(args ...any) (string, string) {
	const key = "ClearKeyProviderID"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.IssuerTableInfo.
			Update().
			SetExpr(schema.Issuer.KeyProviderID.Name, exprNull).
			Where(orgIsExpr, nil).
			Where(schema.Issuer.KeyProviderID.Name+" = ?", nil).
			Where(schema.Issuer.Status.Name + " = " + destroyedStatus)
	})
}

// UpdateKeyProviderRequest defines the verified credentials of a key
// provider, which make it Active
type UpdateKeyProviderRequest struct {
	ID uint64
	// OrgID is the org of the key provider. A provider of another org is not
	// found.
	OrgID uint64
	// Version is the updated_at of the row the credentials were checked
	// against. A row that changed since is not updated.
	Version time.Time
	// LastCheckedAt is the checked_at of the row the credentials were checked
	// against, zero when it had none. A row whose role was checked since is
	// not updated: that result can be the later one.
	LastCheckedAt xdb.Time
	// IssuerID is the issuer whose key the credentials reached
	// (GetKeyProviderIssuer); zero when no issuer names the provider. The
	// row is not updated when it is another one now.
	IssuerID uint64
	// Config is the settings with the public part of the credentials
	Config model.JSON
	// Credentials are the wrapped credentials; empty for a role
	Credentials xdb.NULLString
}

// Validate returns ErrOrgRequired when the request names no org
func (r *UpdateKeyProviderRequest) Validate() error {
	return CheckOrg(r.OrgID)
}

// UpdateKeyProvider returns SQL query to store the verified credentials of a
// key provider and make it Active, which ends the result of the checks of the
// former ones. The arguments are the config, the credentials, the Active
// status, the ID, the org, the version of the row and the time of its last
// check.
func UpdateKeyProvider(args ...any) (string, string) {
	const key = "UpdateKeyProvider"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.KeyProviderTableInfo.
			Update().
			Set(schema.KeyProvider.Config.Name, nil).
			Set(schema.KeyProvider.Credentials.Name, nil).
			Set(schema.KeyProvider.Status.Name, nil).
			SetExpr(schema.KeyProvider.VerifiedAt.Name, exprNow).
			SetExpr(schema.KeyProvider.RoleCheck.Name, uncheckedRole).
			SetExpr(schema.KeyProvider.CheckedAt.Name, exprNull).
			SetExpr(schema.KeyProvider.UpdatedAt.Name, exprNextVersion).
			Where(schema.KeyProvider.ID.Name+" = ?", nil).
			Where(orgIsExpr, nil).
			Where(schema.KeyProvider.UpdatedAt.Name+" = ?", nil).
			Where(schema.KeyProvider.CheckedAt.Name+" IS NOT DISTINCT FROM ?", nil).
			Returning(schema.KeyProviderTableInfo.AllColumns())
	})
}

// ListRoleKeyProvidersRequest defines request to list the Active key
// providers of every org whose credentials are a role, to check the role
// again
type ListRoleKeyProvidersRequest struct {
	// Limit specifies maximum number of records to return
	Limit uint32
	// Cursor specifies the position of the page, zero for the first
	Cursor Cursor
}

// QueryParams returns the query params builder
func (r *ListRoleKeyProvidersRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("ListRoleKeyProviders")
	setPage(b, Limit(r.Limit), r.Cursor)
	return b
}

// ListRoleKeyProviders returns SQL query to list the Active key providers of
// every org whose credentials are a role, newest first
func ListRoleKeyProviders(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.KeyProviderTableInfo.
			Select().
			Where(schema.KeyProvider.Status.Name + " = " + activeKeyProvider).
			Where(hasRole)
		pageByIDDesc(q, p)
		return q
	})
}

// SetKeyProviderCheckRequest defines the result of a repeated check of the
// role of a key provider
type SetKeyProviderCheckRequest struct {
	ID uint64
	// OrgID is the org of the key provider
	OrgID uint64
	// Version is the updated_at of the row that was checked. The result of
	// former credentials is not stored.
	Version time.Time
	// LastCheckedAt is the checked_at of the row that was checked, zero when
	// it had none. The result is not stored when another check was since.
	LastCheckedAt xdb.Time
	// Result of the check: any but Unknown
	Result pb.KeyProviderCheck_Enum
}

// Validate returns an error when the request names no org or has no result
func (r *SetKeyProviderCheckRequest) Validate() error {
	switch r.Result {
	case pb.KeyProviderCheck_Passed, pb.KeyProviderCheck_Open, pb.KeyProviderCheck_Denied:
	default:
		return errors.Errorf("invalid result of the check of a key provider: %d", r.Result)
	}
	return CheckOrg(r.OrgID)
}

// SetKeyProviderCheck returns SQL query to store the result of a repeated
// check of the role of a key provider. It leaves updated_at, the version of
// the row, as it is: the credentials are the same. The arguments are the
// result, the ID, the org, the version of the row and the time of its last
// check.
func SetKeyProviderCheck(args ...any) (string, string) {
	const key = "SetKeyProviderCheck"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.KeyProviderTableInfo.
			Update().
			Set(schema.KeyProvider.RoleCheck.Name, nil).
			SetExpr(schema.KeyProvider.CheckedAt.Name, exprNextCheck).
			Where(schema.KeyProvider.ID.Name+" = ?", nil).
			Where(orgIsExpr, nil).
			Where(schema.KeyProvider.UpdatedAt.Name+" = ?", nil).
			Where(schema.KeyProvider.CheckedAt.Name+" IS NOT DISTINCT FROM ?", nil)
	})
}

// DeleteKeyProvider returns SQL query to delete a key provider of an org and
// return its row. The arguments are the ID and the org.
func DeleteKeyProvider(args ...any) (string, string) {
	const key = "DeleteKeyProvider"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.KeyProviderTableInfo.
			DeleteFrom().
			Where(schema.KeyProvider.ID.Name+" = ?", nil).
			Where(orgIsExpr, nil).
			Returning(schema.KeyProviderTableInfo.AllColumns())
	})
}
