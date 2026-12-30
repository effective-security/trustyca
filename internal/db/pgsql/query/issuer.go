package query

import (
	"encoding/json"
	"slices"
	"strconv"
	"strings"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xdb/xsql"
	"github.com/lib/pq"
)

// RegisterIssuer returns SQL query to insert an issuer
func RegisterIssuer(args ...any) (string, string) {
	const key = "RegisterIssuer"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.IssuerTableInfo.
			InsertInto().
			Returning(schema.IssuerTableInfo.AllColumns())
		q.NewRow().
			Set(schema.Issuer.ID.Name, nil).
			Set(schema.Issuer.OrgID.Name, nil).
			Set(schema.Issuer.ProjectID.Name, nil).
			Set(schema.Issuer.Label.Name, nil).
			Set(schema.Issuer.Type.Name, nil).
			Set(schema.Issuer.Status.Name, nil).
			Set(schema.Issuer.ParentID.Name, nil).
			Set(schema.Issuer.Skid.Name, nil).
			Set(schema.Issuer.SpkiSha256.Name, nil).
			Set(schema.Issuer.Ikid.Name, nil).
			Set(schema.Issuer.SerialNumber.Name, nil).
			Set(schema.Issuer.Subject.Name, nil).
			Set(schema.Issuer.Issuer.Name, nil).
			Set(schema.Issuer.Sha256.Name, nil).
			Set(schema.Issuer.NotBefore.Name, nil).
			Set(schema.Issuer.NotAfter.Name, nil).
			Set(schema.Issuer.Pem.Name, nil).
			Set(schema.Issuer.ChainPem.Name, nil).
			Set(schema.Issuer.RootPem.Name, nil).
			Set(schema.Issuer.CsrPem.Name, nil).
			Set(schema.Issuer.KeyProviderID.Name, nil).
			Set(schema.Issuer.KeyProvider.Name, nil).
			Set(schema.Issuer.KeyID.Name, nil).
			Set(schema.Issuer.KeyProtected.Name, nil).
			Set(schema.Issuer.Config.Name, nil).
			Set(schema.Issuer.CrlNumber.Name, nil).
			Set(schema.Issuer.CrlSign.Name, nil).
			Set(schema.Issuer.CaProfile.Name, nil).
			SetExpr(schema.Issuer.CreatedAt.Name, exprNow).
			SetExpr(schema.Issuer.UpdatedAt.Name, exprNow)
		return q
	})
}

// issuerFromStatusFlag marks an update of an issuer that must have a status
const issuerFromStatusFlag int32 = 4

// UpdateIssuerRequest defines request to update the lifecycle status or the
// runtime settings of an issuer. The DB layer does not enforce the status
// transitions (Pending -> Active -> Archived -> Destroyed): the service does.
type UpdateIssuerRequest struct {
	ID uint64
	// OrgID is the org the issuer belongs to. An issuer of another org is
	// not found.
	OrgID uint64
	// Status changes the lifecycle status when set; Destroyed also clears the
	// protected key material, because a destroyed issuer holds no key
	Status pb.IssuerStatus_Enum
	// FromStatus, when set, is the status the issuer must have: one that got
	// another status since the caller read it is not found, so that of the
	// requests that change the status at once one succeeds
	FromStatus pb.IssuerStatus_Enum
	// Config replaces the runtime settings (pb.IssuerConfig) when set
	Config json.RawMessage
}

// QueryParams returns the query params builder
func (r *UpdateIssuerRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("UpdateIssuer")
	if r.Status != pb.IssuerStatus_Unknown {
		b.Set(schema.Issuer.Status.Position, r.Status)
		if r.Status == pb.IssuerStatus_Destroyed {
			addNullColumn(b, schema.Issuer.KeyProtected.Name)
		}
	}
	if len(r.Config) > 0 {
		b.Set(schema.Issuer.Config.Position, string(r.Config))
	}
	b.AddArgs(r.ID, r.OrgID)
	if r.FromStatus != pb.IssuerStatus_Unknown {
		addFlag(b, issuerFromStatusFlag)
		b.AddArgs(r.FromStatus)
	}
	return b
}

// UpdateIssuer returns SQL query to update an issuer. The updated_at it sets
// is greater than the former one, as in ActivateIssuer and SetIssuerStatus: an
// issuer in memory is built again only for a row with a greater one.
func UpdateIssuer(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.IssuerTableInfo.
			Update().
			Where(schema.Issuer.ID.Name+" = ?", nil).
			Returning(schema.IssuerTableInfo.AllColumns())
		whereOrgIs(q)
		if slices.Contains(p.GetFlags(), issuerFromStatusFlag) {
			q.Where(schema.Issuer.Status.Name+" = ?", nil)
		}
		if p.IsSet(schema.Issuer.Status.Position) {
			q.Set(schema.Issuer.Status.Name, nil)
		}
		if isNullColumn(p, schema.Issuer.KeyProtected.Name) {
			q.SetExpr(schema.Issuer.KeyProtected.Name, exprNull)
		}
		if p.IsSet(schema.Issuer.Config.Position) {
			q.Set(schema.Issuer.Config.Name, nil)
		}
		q.SetExpr(schema.Issuer.UpdatedAt.Name, exprNextUpdatedAt)
		return q
	})
}

// ActivateIssuer returns SQL query to set the certificate of a Pending
// issuer, clear its CSR and make it Active, with a greater updated_at. The
// arguments are the certificate columns, the Active status, the issuer ID, the
// Pending status and the org of the issuer.
func ActivateIssuer(args ...any) (string, string) {
	const key = "ActivateIssuer"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.IssuerTableInfo.
			Update().
			Set(schema.Issuer.Skid.Name, nil).
			Set(schema.Issuer.SpkiSha256.Name, nil).
			Set(schema.Issuer.Ikid.Name, nil).
			Set(schema.Issuer.SerialNumber.Name, nil).
			Set(schema.Issuer.Subject.Name, nil).
			Set(schema.Issuer.Issuer.Name, nil).
			Set(schema.Issuer.Sha256.Name, nil).
			Set(schema.Issuer.NotBefore.Name, nil).
			Set(schema.Issuer.NotAfter.Name, nil).
			Set(schema.Issuer.Pem.Name, nil).
			Set(schema.Issuer.ChainPem.Name, nil).
			Set(schema.Issuer.RootPem.Name, nil).
			Set(schema.Issuer.CrlSign.Name, nil).
			SetExpr(schema.Issuer.CsrPem.Name, exprEmptyString).
			Set(schema.Issuer.Status.Name, nil).
			SetExpr(schema.Issuer.UpdatedAt.Name, exprNextUpdatedAt).
			Where(schema.Issuer.ID.Name+" = ?", nil).
			Where(schema.Issuer.Status.Name+" = ?", nil).
			Where(orgIsExpr, nil).
			Returning(schema.IssuerTableInfo.AllColumns())
	})
}

// SetIssuerStatus returns SQL query to move an issuer from one status to
// another, with a greater updated_at: the current status is part of the
// condition, so an issuer that changed in the meantime is kept. The arguments
// are the new status, the issuer ID, the current status and the org of the
// issuer.
func SetIssuerStatus(args ...any) (string, string) {
	const key = "SetIssuerStatus"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.IssuerTableInfo.
			Update().
			Set(schema.Issuer.Status.Name, nil).
			SetExpr(schema.Issuer.UpdatedAt.Name, exprNextUpdatedAt).
			Where(schema.Issuer.ID.Name+" = ?", nil).
			Where(schema.Issuer.Status.Name+" = ?", nil).
			Where(orgIsExpr, nil).
			Returning(schema.IssuerTableInfo.AllColumns())
	})
}

// DeleteIssuerByStatus returns SQL query to delete an issuer that has a
// status and to return its row: the status is part of the condition, so a
// Pending issuer activated in the meantime is kept. The arguments are the
// issuer ID, the status and the org of the issuer.
func DeleteIssuerByStatus(args ...any) (string, string) {
	const key = "DeleteIssuerByStatus"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.IssuerTableInfo.
			DeleteFrom().
			Where(schema.Issuer.ID.Name+" = ?", nil).
			Where(schema.Issuer.Status.Name+" = ?", nil).
			Where(orgIsExpr, nil).
			Returning(schema.IssuerTableInfo.AllColumns())
	})
}

// SetIssuerCrlNumber returns SQL query to record the number of a published
// CRL on the issuer whose SKID is the CRL's IKID. The number must be greater
// than the current one, so the CRL number of an IKID only grows. It leaves
// updated_at as it is: the key and the settings are the same, so an issuer in
// memory is not built again for each CRL. The arguments are the number, the
// issuer ID, the IKID and the number.
func SetIssuerCrlNumber(args ...any) (string, string) {
	const key = "SetIssuerCrlNumber"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.IssuerTableInfo.
			Update().
			Set(schema.Issuer.CrlNumber.Name, nil).
			Where(schema.Issuer.ID.Name+" = ?", nil).
			Where(schema.Issuer.Skid.Name+" = ?", nil).
			Where(schema.Issuer.CrlNumber.Name+" < ?", nil).
			Returning(schema.IssuerTableInfo.AllColumns())
	})
}

// FindIssuerRequest specifies an issuer by its exact scope and label:
// the org is required, a zero ProjectID is the org scope
type FindIssuerRequest struct {
	OrgID     uint64
	ProjectID uint64
	Label     string
}

// Validate returns ErrOrgRequired when the request names no org
func (r *FindIssuerRequest) Validate() error {
	return CheckOrg(r.OrgID)
}

// QueryParams returns the query params builder
func (r *FindIssuerRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("FindIssuer")
	setTenancy(b, schema.Issuer.OrgID.Position, schema.Issuer.ProjectID.Position, r.OrgID, r.ProjectID)
	b.Set(schema.Issuer.Label.Position, r.Label)
	return b
}

// issuerActive and issuerPending are the statuses of the issuers that hold a
// label, as the statements spell them: the partial unique index of the labels
// is written with the numbers
var (
	issuerActive  = strconv.Itoa(int(pb.IssuerStatus_Active))
	issuerPending = strconv.Itoa(int(pb.IssuerStatus_Pending))
)

// FindIssuer returns SQL query to find an issuer by scope and label, one row
// at most: a renewed issuer shares its label with the ones it replaced, so the
// Active issuer comes first, then the Pending one, then the newest of the
// others.
func FindIssuer(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.IssuerTableInfo.Select()
		whereTenancy(q, p, schema.Issuer.OrgID.Position, schema.Issuer.ProjectID.Position)
		q.Where(schema.Issuer.Label.Name+" = ?", nil)
		q.OrderBy(
			"("+schema.Issuer.Status.Name+" = "+issuerActive+") DESC",
			"("+schema.Issuer.Status.Name+" = "+issuerPending+") DESC",
			schema.Issuer.ID.Name+" DESC")
		q.Clause("LIMIT 1")
		return q
	})
}

// GetLabelIssuersRequest specifies the issuers that hold a label in its
// exact scope: the org is required, a zero ProjectID is the org scope
type GetLabelIssuersRequest struct {
	OrgID     uint64
	ProjectID uint64
	Label     string
}

// Validate returns ErrOrgRequired when the request names no org
func (r *GetLabelIssuersRequest) Validate() error {
	return CheckOrg(r.OrgID)
}

// QueryParams returns the query params builder
func (r *GetLabelIssuersRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("GetLabelIssuers")
	setTenancy(b, schema.Issuer.OrgID.Position, schema.Issuer.ProjectID.Position, r.OrgID, r.ProjectID)
	b.Set(schema.Issuer.Label.Position, r.Label)
	return b
}

// GetLabelIssuers returns SQL query to get the Active and the Pending issuer
// of a scope and label, the Active one first: at most two rows, by the
// unique_issuer_org_project_label index
func GetLabelIssuers(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.IssuerTableInfo.Select()
		whereTenancy(q, p, schema.Issuer.OrgID.Position, schema.Issuer.ProjectID.Position)
		q.Where(schema.Issuer.Label.Name+" = ?", nil)
		q.Where(schema.Issuer.Status.Name + " IN (" + issuerActive + ", " + issuerPending + ")")
		q.OrderBy("(" + schema.Issuer.Status.Name + " = " + issuerActive + ") DESC")
		return q
	})
}

// issuerResponder is the label of the profile that the settings of an issuer
// (pb.IssuerConfig) name as its delegated OCSP responder
const issuerResponder = "config ->> 'DelegatedOcspProfile'"

// responderIssuerColumns are the columns of a model.ResponderIssuer
var responderIssuerColumns = strings.Join([]string{
	schema.Issuer.ID.Name,
	schema.Issuer.Label.Name,
	schema.Issuer.Config.Name,
}, ", ")

// ListResponderIssuersRequest defines request to list the issuers that have
// the profile of a scope and label as their delegated OCSP responder, newest
// first: the org is required, a zero ProjectID is the org scope
type ListResponderIssuersRequest struct {
	OrgID     uint64
	ProjectID uint64
	// Profile is the label of the profile
	Profile string
	// Limit specifies maximum number of records to return
	Limit uint32
	// Cursor specifies the position of the page, zero for the first
	Cursor Cursor
}

// Validate returns ErrOrgRequired when the request names no org
func (r *ListResponderIssuersRequest) Validate() error {
	return CheckOrg(r.OrgID)
}

// QueryParams returns the query params builder
func (r *ListResponderIssuersRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("ListResponderIssuers")
	setOrgScope(b, schema.Issuer.OrgID.Position, r.OrgID)
	setProjectScope(b, schema.Issuer.ProjectID.Position, r.ProjectID, pb.Scope_Undefined)
	b.Set(schema.Issuer.Config.Position, r.Profile)
	setPage(b, Limit(r.Limit), r.Cursor)
	return b
}

// ListResponderIssuers returns SQL query to list the issuers with a key that
// name the label as their delegated OCSP responder and resolve it to the
// profile of the scope: the issuers of the project, or, for an org-wide
// profile, those of the org and of its projects without a profile of the label
func ListResponderIssuers(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		issuer := schema.IssuerTableInfo.SchemaName + "."
		profile := schema.CertificateProfileTableInfo.SchemaName + "."
		q := schema.IssuerTableInfo.Select(responderIssuerColumns)
		whereTenancy(q, p, schema.Issuer.OrgID.Position, schema.Issuer.ProjectID.Position)
		q.Where(issuerResponder+" = ?", nil)
		q.Where(schema.Issuer.Status.Name + " NOT IN (" + destroyedStatus + ", " + externalStatus + ")")
		if !p.IsSet(schema.Issuer.ProjectID.Position) {
			q.Where("NOT EXISTS (SELECT 1 FROM " + schema.CertificateProfileTableInfo.SchemaName +
				" WHERE " + profile + schema.CertificateProfile.OrgID.Name + " = " + issuer + schema.Issuer.OrgID.Name +
				" AND " + profile + schema.CertificateProfile.ProjectID.Name + " = " + issuer + schema.Issuer.ProjectID.Name +
				" AND " + profile + schema.CertificateProfile.Label.Name + " = " + issuer + issuerResponder + ")")
		}
		pageByIDDesc(q, p)
		return q
	})
}

// GetIssuerBySKID returns SQL query to find an issuer by its Subject Key
// Identifier, which is the IKID of the certificates it issued. The first
// row is the answer: the issuer that has the key in the deployment, or else
// the oldest row of an upstream CA, which every org under it has with the
// same certificate.
func GetIssuerBySKID(args ...any) (string, string) {
	const key = "GetIssuerBySKID"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.IssuerTableInfo.
			Select().
			Where(schema.Issuer.Skid.Name+" = ?", nil).
			OrderBy("("+schema.Issuer.Status.Name+" = "+externalStatus+")", schema.Issuer.ID.Name)
	})
}

// CountIssuersRequest defines request to count the issuers of an org by
// lifecycle status: of the whole org, of one project, or of the org-wide
// scope and the projects of ProjectIDs. The org is required: the counts
// are a tenant's.
type CountIssuersRequest struct {
	// OrgID is the org whose issuers are counted
	OrgID uint64
	// ProjectID limits the count to the project
	ProjectID uint64
	// ProjectIDs limits the count to the org-wide rows and the rows of the
	// projects, for a caller with grants in some projects only; nil applies
	// no project filter and an empty list keeps the org-wide rows.
	// ProjectID takes precedence.
	ProjectIDs []uint64
}

// Validate returns ErrOrgRequired when the request names no org
func (r *CountIssuersRequest) Validate() error {
	return CheckOrg(r.OrgID)
}

// QueryParams returns the query params builder
func (r *CountIssuersRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("CountIssuers")
	setOrgScope(b, schema.Issuer.OrgID.Position, r.OrgID)
	setProjectScope(b, schema.Issuer.ProjectID.Position, r.ProjectID, pb.Scope_Undefined)
	setVisibleProjects(b, schema.Issuer.ProjectID.Position, r.ProjectIDs)
	return b
}

// CountIssuers returns SQL query to count the issuers of a scope by
// status: a row per status with issuers, served by the
// idx_issuer_org_project_status index
func CountIssuers(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.IssuerTableInfo.Select(schema.Issuer.Status.Name + ", " + exprCount)
		whereTenancy(q, p, schema.Issuer.OrgID.Position, schema.Issuer.ProjectID.Position)
		q.GroupBy(schema.Issuer.Status.Name)
		return q
	})
}

// ListIssuersRequest defines request to list issuers, newest first.
// The request names its org scope: OrgID or AllOrgs; without
// ProjectID and Scope the issuers of every scope of the org are returned.
type ListIssuersRequest struct {
	// OrgID limits the result to the org
	OrgID uint64
	// AllOrgs returns the issuers of every org when OrgID is zero, for
	// the service's own tasks
	AllOrgs bool
	// ProjectID limits the result to the project
	ProjectID uint64
	// Scope limits the result to Org scope (project_id IS NULL) or
	// Project scope (project_id IS NOT NULL) issuers
	Scope pb.Scope_Enum
	// ProjectIDs limits the result to the org-wide rows and the rows of the
	// projects, for a caller with grants in some projects only; nil applies
	// no project filter and an empty list keeps the org-wide rows. ProjectID
	// and Scope take precedence.
	ProjectIDs []uint64
	// ParentID limits the result to the issuers signed by the parent
	ParentID uint64
	// Label limits the result to the issuers with the label, in every scope
	// the request covers
	Label string
	// Status limits the result to the lifecycle status
	Status pb.IssuerStatus_Enum
	// Type limits the result to the authority type
	Type pb.AuthorityType_Enum
	// IDs limits the result to the issuers with the IDs; empty applies no
	// filter
	IDs []uint64
	// IKIDs limits the result to the issuers with the key identifiers, as
	// the certificates they issued carry them (the SKID of the issuer);
	// empty applies no filter
	IKIDs []string
	// Limit specifies maximum number of records to return
	Limit uint32
	// Cursor specifies the position of the page, zero for the first
	Cursor Cursor
}

// Validate returns ErrOrgScopeRequired when the request names no org scope
func (r *ListIssuersRequest) Validate() error {
	return checkListScope(r.OrgID, r.AllOrgs)
}

// QueryParams returns the query params builder
func (r *ListIssuersRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("ListIssuers")
	setOrgScope(b, schema.Issuer.OrgID.Position, r.OrgID)
	setProjectScope(b, schema.Issuer.ProjectID.Position, r.ProjectID, r.Scope)
	setVisibleProjects(b, schema.Issuer.ProjectID.Position, r.ProjectIDs)
	if r.ParentID != 0 {
		b.Set(schema.Issuer.ParentID.Position, r.ParentID)
	}
	if r.Label != "" {
		b.Set(schema.Issuer.Label.Position, r.Label)
	}
	if r.Status != pb.IssuerStatus_Unknown {
		b.Set(schema.Issuer.Status.Position, r.Status)
	}
	if r.Type != pb.AuthorityType_Unknown {
		b.Set(schema.Issuer.Type.Position, r.Type)
	}
	if len(r.IDs) > 0 {
		b.Set(schema.Issuer.ID.Position, idArray(r.IDs))
	}
	if len(r.IKIDs) > 0 {
		b.Set(schema.Issuer.Skid.Position, pq.StringArray(r.IKIDs))
	}
	setPage(b, r.Limit, r.Cursor)
	return b
}

// ListIssuers returns SQL query to list issuers
func ListIssuers(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.IssuerTableInfo.Select()
		whereTenancy(q, p, schema.Issuer.OrgID.Position, schema.Issuer.ProjectID.Position)
		if p.IsSet(schema.Issuer.ParentID.Position) {
			q.Where(schema.Issuer.ParentID.Name+" = ?", nil)
		}
		if p.IsSet(schema.Issuer.Label.Position) {
			q.Where(schema.Issuer.Label.Name+" = ?", nil)
		}
		if p.IsSet(schema.Issuer.Status.Position) {
			q.Where(schema.Issuer.Status.Name+" = ?", nil)
		}
		if p.IsSet(schema.Issuer.Type.Position) {
			q.Where(schema.Issuer.Type.Name+" = ?", nil)
		}
		if p.IsSet(schema.Issuer.ID.Position) {
			q.Where(schema.Issuer.ID.Name+" = ANY(?)", nil)
		}
		if p.IsSet(schema.Issuer.Skid.Position) {
			q.Where(schema.Issuer.Skid.Name+" = ANY(?)", nil)
		}
		pageByIDDesc(q, p)
		return q
	})
}
