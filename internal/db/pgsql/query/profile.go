package query

import (
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xdb/xsql"
	"github.com/lib/pq"
)

// RegisterProfile returns SQL query to create a certificate profile, or to
// replace the issuer label, status and config of the profile with the same
// label in the same scope. The updated_at of a replaced profile is greater
// than the former one, also when the two are of one millisecond: an issuer
// in memory tells the versions of a profile by it.
func RegisterProfile(args ...any) (string, string) {
	const key = "RegisterProfile"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.CertificateProfileTableInfo.
			InsertInto().
			Clause(`ON CONFLICT ON CONSTRAINT unique_certificate_profile_org_project_label DO UPDATE SET 
	issuer_label = EXCLUDED.issuer_label, 
	status = EXCLUDED.status, 
	config = EXCLUDED.config, 
	updated_at = ` + nextUpdatedAt(schema.CertificateProfileTableInfo.Name+"."+schema.CertificateProfile.UpdatedAt.Name)).
			Returning(schema.CertificateProfileTableInfo.AllColumns())
		q.NewRow().
			Set(schema.CertificateProfile.ID.Name, nil).
			Set(schema.CertificateProfile.OrgID.Name, nil).
			Set(schema.CertificateProfile.ProjectID.Name, nil).
			Set(schema.CertificateProfile.Label.Name, nil).
			Set(schema.CertificateProfile.IssuerLabel.Name, nil).
			Set(schema.CertificateProfile.Status.Name, nil).
			Set(schema.CertificateProfile.Config.Name, nil).
			SetExpr(schema.CertificateProfile.CreatedAt.Name, exprNow).
			SetExpr(schema.CertificateProfile.UpdatedAt.Name, exprNow)
		return q
	})
}

// FindProfileRequest specifies a profile by its exact scope and label:
// the org is required, a zero ProjectID is the org scope
type FindProfileRequest struct {
	OrgID     uint64
	ProjectID uint64
	Label     string
}

// Validate returns ErrOrgRequired when the request names no org
func (r *FindProfileRequest) Validate() error {
	return CheckOrg(r.OrgID)
}

// QueryParams returns the query params builder
func (r *FindProfileRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("FindProfile")
	setTenancy(b, schema.CertificateProfile.OrgID.Position, schema.CertificateProfile.ProjectID.Position, r.OrgID, r.ProjectID)
	b.Set(schema.CertificateProfile.Label.Position, r.Label)
	return b
}

// FindProfile returns SQL query to find a profile by scope and label
func FindProfile(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.CertificateProfileTableInfo.Select()
		whereTenancy(q, p, schema.CertificateProfile.OrgID.Position, schema.CertificateProfile.ProjectID.Position)
		q.Where(schema.CertificateProfile.Label.Name+" = ?", nil)
		return q
	})
}

// ListProfilesRequest defines request to list certificate profiles, newest
// first. The request names its org scope: OrgID or AllOrgs;
// without ProjectID and Scope the profiles of every scope of the org are
// returned.
type ListProfilesRequest struct {
	// OrgID limits the result to the org
	OrgID uint64
	// AllOrgs returns the profiles of every org when OrgID is zero
	AllOrgs bool
	// ProjectID limits the result to the project
	ProjectID uint64
	// Scope limits the result to Org scope (project_id IS NULL) or
	// Project scope (project_id IS NOT NULL) profiles
	Scope pb.Scope_Enum
	// ProjectIDs limits the result to the org-wide rows and the rows of the
	// projects, for a caller with grants in some projects only; nil applies
	// no project filter and an empty list keeps the org-wide rows. ProjectID
	// and Scope take precedence.
	ProjectIDs []uint64
	// IssuerLabel limits the result to the profiles bound to the issuer label
	IssuerLabel string
	// Status limits the result to the status
	Status pb.ItemStatus_Enum
	// IDs limits the result to the profiles with the IDs; empty applies no
	// filter
	IDs []uint64
	// Labels limits the result to the profiles with the labels, in every
	// scope the request covers; empty applies no filter
	Labels []string
	// Limit specifies maximum number of records to return
	Limit uint32
	// Cursor specifies the position of the page, zero for the first
	Cursor Cursor
}

// Validate returns ErrOrgScopeRequired when the request names no org scope
func (r *ListProfilesRequest) Validate() error {
	return checkListScope(r.OrgID, r.AllOrgs)
}

// QueryParams returns the query params builder
func (r *ListProfilesRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("ListProfiles")
	setOrgScope(b, schema.CertificateProfile.OrgID.Position, r.OrgID)
	setProjectScope(b, schema.CertificateProfile.ProjectID.Position, r.ProjectID, r.Scope)
	setVisibleProjects(b, schema.CertificateProfile.ProjectID.Position, r.ProjectIDs)
	if r.IssuerLabel != "" {
		b.Set(schema.CertificateProfile.IssuerLabel.Position, r.IssuerLabel)
	}
	if r.Status != pb.ItemStatus_Unknown {
		b.Set(schema.CertificateProfile.Status.Position, r.Status)
	}
	if len(r.IDs) > 0 {
		b.Set(schema.CertificateProfile.ID.Position, idArray(r.IDs))
	}
	if len(r.Labels) > 0 {
		b.Set(schema.CertificateProfile.Label.Position, pq.StringArray(r.Labels))
	}
	setPage(b, r.Limit, r.Cursor)
	return b
}

// ListProfiles returns SQL query to list certificate profiles
func ListProfiles(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.CertificateProfileTableInfo.Select()
		whereTenancy(q, p, schema.CertificateProfile.OrgID.Position, schema.CertificateProfile.ProjectID.Position)
		if p.IsSet(schema.CertificateProfile.IssuerLabel.Position) {
			q.Where(schema.CertificateProfile.IssuerLabel.Name+" = ?", nil)
		}
		if p.IsSet(schema.CertificateProfile.Status.Position) {
			q.Where(schema.CertificateProfile.Status.Name+" = ?", nil)
		}
		if p.IsSet(schema.CertificateProfile.ID.Position) {
			q.Where(schema.CertificateProfile.ID.Name+" = ANY(?)", nil)
		}
		if p.IsSet(schema.CertificateProfile.Label.Position) {
			q.Where(schema.CertificateProfile.Label.Name+" = ANY(?)", nil)
		}
		pageByIDDesc(q, p)
		return q
	})
}
