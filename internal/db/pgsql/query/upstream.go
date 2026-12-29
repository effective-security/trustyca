package query

import (
	"strconv"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xdb/xsql"
	"github.com/lib/pq"
)

// externalStatus is the status of an upstream CA as the statements of this
// file spell it: the partial unique indexes of the issuer table are written
// with the number, and a conflict target must repeat their predicate
var externalStatus = strconv.Itoa(int(pb.IssuerStatus_External))

// issuerKeyLockPrefix separates the advisory locks of the key identifiers
// from any other use of advisory locks in the database
const issuerKeyLockPrefix = "trustyca.issuer.skid:"

// LockIssuerKey returns SQL query to hold a lock on a key identifier until
// the transaction ends: the rows of a key identifier agree with each other
// (one certificate, and either a key in the deployment or upstream CAs),
// which no constraint can say, so the statements that check it and write
// take the lock first. The argument is the key identifier.
func LockIssuerKey() string {
	return "SELECT pg_advisory_xact_lock(hashtextextended('" + issuerKeyLockPrefix + "' || $1, 0))"
}

// issuerSpkiLockPrefix separates the advisory locks of the keys from the
// ones of the key identifiers: a key identifier may be the SHA-256 of the
// SubjectPublicKeyInfo, which is what names the key
const issuerSpkiLockPrefix = "trustyca.issuer.spki:"

// LockIssuerSpki returns SQL query to hold a lock on a key until the
// transaction ends, as LockIssuerKey does on a key identifier: the rows of
// a key agree with each other under every identifier that a certificate
// gives it. A statement that takes both takes the locks of the key
// identifiers first, then the ones of the keys, each kind in the order of
// its values. The argument is the SHA-256 of the SubjectPublicKeyInfo.
func LockIssuerSpki() string {
	return "SELECT pg_advisory_xact_lock(hashtextextended('" + issuerSpkiLockPrefix + "' || $1, 0))"
}

// GetIssuerKeyUse returns SQL query to count the rows of a key, which are
// the ones with its key identifier and the ones with the key itself under
// another identifier: the issuers that have the key in the deployment, the
// upstream CAs, and the upstream CAs with another certificate. The
// arguments are the key identifier, the SHA-256 of the certificate to
// compare with and the SHA-256 of the SubjectPublicKeyInfo.
func GetIssuerKeyUse() string {
	return "SELECT" +
		" COUNT(*) FILTER (WHERE " + schema.Issuer.Status.Name + " <> " + externalStatus + ")," +
		" COUNT(*) FILTER (WHERE " + schema.Issuer.Status.Name + " = " + externalStatus + ")," +
		" COUNT(*) FILTER (WHERE " + schema.Issuer.Status.Name + " = " + externalStatus +
		" AND " + schema.Issuer.Sha256.Name + " <> $2)" +
		" FROM " + schema.IssuerTableInfo.SchemaName +
		" WHERE " + schema.Issuer.Skid.Name + " = $1" +
		" OR " + schema.Issuer.SpkiSha256.Name + " = $3"
}

// RegisterUpstreamIssuer returns SQL query to insert the row of an upstream
// CA of an org; an org that has the upstream CA keeps its row, and no row
// is returned. The arguments are the columns of RegisterIssuer.
func RegisterUpstreamIssuer(args ...any) (string, string) {
	const key = "RegisterUpstreamIssuer"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.IssuerTableInfo.
			InsertInto().
			Clause("ON CONFLICT (" + schema.Issuer.OrgID.Name + ", " + schema.Issuer.Skid.Name + ")" +
				" WHERE " + schema.Issuer.Status.Name + " = " + externalStatus + " DO NOTHING").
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
			SetExpr(schema.Issuer.CreatedAt.Name, exprNow).
			SetExpr(schema.Issuer.UpdatedAt.Name, exprNow)
		return q
	})
}

// GetOrgIssuerBySKID returns SQL query to find the issuer of an org by its
// Subject Key Identifier: the issuer with the key, or the row the org has
// of an upstream CA. The arguments are the org and the key identifier.
func GetOrgIssuerBySKID(args ...any) (string, string) {
	const key = "GetOrgIssuerBySKID"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.IssuerTableInfo.
			Select().
			Where(orgIsExpr, nil).
			Where(schema.Issuer.Skid.Name+" = ?", nil)
	})
}

// ListSignedIssuersRequest defines request to list the issuers of every org
// that a CA signed, newest first, by the serial numbers of their
// certificates: the ones a CRL of the CA lists. Each org has its own row of
// an upstream CA, so one serial number can have a row per org. An issuer
// that was reported for that CRL, or for a later one, is left out.
type ListSignedIssuersRequest struct {
	// Issuer is the name of the CA, as the certificates have it. Two CAs can
	// have one name: the caller verifies who signed a certificate
	Issuer string
	// SerialNumbers are the serial numbers of the certificates
	SerialNumbers []string
	// Statuses are the lifecycle statuses of the issuers
	Statuses []pb.IssuerStatus_Enum
	// CrlNumber is the number of the CRL
	CrlNumber int64
	// Limit specifies maximum number of records to return
	Limit uint32
	// Cursor specifies the position of the page, zero for the first
	Cursor Cursor
}

// Validate returns an error when the request has no filter: the list spans
// the orgs, so it is never the whole table
func (r *ListSignedIssuersRequest) Validate() error {
	switch {
	case r.Issuer == "":
		return errors.New("issuer name is required")
	case len(r.SerialNumbers) == 0:
		return errors.New("serial numbers are required")
	case len(r.Statuses) == 0:
		return errors.New("issuer statuses are required")
	case r.CrlNumber <= 0:
		return errors.New("crl number is required")
	}
	return nil
}

// QueryParams returns the query params builder
func (r *ListSignedIssuersRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("ListSignedIssuers")
	b.Set(schema.Issuer.Status.Position, issuerStatusArray(r.Statuses))
	b.Set(schema.Issuer.SerialNumber.Position, pq.StringArray(r.SerialNumbers))
	b.Set(schema.Issuer.Issuer.Position, r.Issuer)
	b.Set(schema.Issuer.CrlNumber.Position, r.CrlNumber)
	setPage(b, Limit(r.Limit), r.Cursor)
	return b
}

// signedIssuerColumns are the columns of a model.SignedIssuer
var signedIssuerColumns = strings.Join([]string{
	schema.Issuer.ID.Name,
	schema.Issuer.OrgID.Name,
	schema.Issuer.ProjectID.Name,
	schema.Issuer.Label.Name,
	schema.Issuer.Status.Name,
	schema.Issuer.SerialNumber.Name,
	schema.Issuer.Pem.Name,
}, ", ")

// StoredCrl names one import of the CRL of an upstream CA: a newer CRL has
// another number, and one that is imported after the CA was gone another ID,
// also when it is the same CRL
type StoredCrl struct {
	// ID is the ID of the row of the CRL
	ID uint64
	// Ikid is the key identifier of the CA
	Ikid string
	// CrlNumber is the number of the CRL
	CrlNumber int64
}

// Validate returns an error when a field is missing
func (c *StoredCrl) Validate() error {
	switch {
	case c.ID == 0:
		return errors.New("crl ID is required")
	case c.Ikid == "":
		return errors.New("crl ikid is required")
	case c.CrlNumber <= 0:
		return errors.New("crl number is required")
	}
	return nil
}

// ReportRevokedIssuerRequest defines request to report to its org an issuer
// that the CRL of the CA above it lists
type ReportRevokedIssuerRequest struct {
	// IssuerID is the ID of the issuer
	IssuerID uint64
	// Crl is the CRL
	Crl StoredCrl
	// Statuses are the lifecycle statuses in which the issuer is reported
	Statuses []pb.IssuerStatus_Enum
}

// Validate returns an error when a field is missing
func (r *ReportRevokedIssuerRequest) Validate() error {
	switch {
	case r.IssuerID == 0:
		return errors.New("issuer ID is required")
	case len(r.Statuses) == 0:
		return errors.New("issuer statuses are required")
	}
	return r.Crl.Validate()
}

// StatusesArg returns the statuses as an argument of SetRevocationReport
func (r *ReportRevokedIssuerRequest) StatusesArg() any {
	return issuerStatusArray(r.Statuses)
}

// notReported is the filter of the issuers that were not reported for a CRL
// with the number, or a later one
var notReported = "NOT EXISTS (SELECT 1 FROM " + schema.RevocationReportTableInfo.SchemaName + " r" +
	" WHERE r." + schema.RevocationReport.IssuerID.Name + " = " + schema.IssuerTableInfo.SchemaName + "." + schema.Issuer.ID.Name +
	" AND r." + schema.RevocationReport.CrlNumber.Name + " >= ?)"

// SetRevocationReport returns SQL query to record that an issuer is reported
// for a CRL: it changes no row when the issuer was reported for that CRL or
// a later one, or has none of the statuses any more. The arguments are the
// issuer ID, the number of the CRL and the statuses.
func SetRevocationReport() string {
	report := &schema.RevocationReport
	return "INSERT INTO " + schema.RevocationReportTableInfo.SchemaName + " AS r (" +
		report.IssuerID.Name + ", " + report.OrgID.Name + ", " + report.ProjectID.Name + ", " + report.CrlNumber.Name + ")" +
		" SELECT " + schema.Issuer.ID.Name + ", " + schema.Issuer.OrgID.Name + ", " + schema.Issuer.ProjectID.Name + ", $2::bigint" +
		" FROM " + schema.IssuerTableInfo.SchemaName +
		" WHERE " + schema.Issuer.ID.Name + " = $1 AND " + schema.Issuer.Status.Name + " = ANY($3)" +
		" ON CONFLICT (" + report.IssuerID.Name + ") DO UPDATE" +
		" SET " + report.CrlNumber.Name + " = EXCLUDED." + report.CrlNumber.Name + ", " + report.UpdatedAt.Name + " = " + exprNow +
		" WHERE r." + report.CrlNumber.Name + " < EXCLUDED." + report.CrlNumber.Name
}

// ListSignedIssuers returns SQL query to list the issuers that name a CA by
// the serial numbers of their certificates, without the ones that were
// reported for the CRL
func ListSignedIssuers(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.IssuerTableInfo.
			Select(signedIssuerColumns).
			Where(schema.Issuer.Status.Name+" = ANY(?)", nil).
			Where(schema.Issuer.SerialNumber.Name+" = ANY(?)", nil).
			Where(schema.Issuer.Issuer.Name+" = ?", nil).
			Where(notReported, nil)
		pageByIDDesc(q, p)
		return q
	})
}

// GetUpstreamIssuer returns SQL query to find the row of an upstream CA of
// an org by ID. The arguments are the issuer ID and the org.
func GetUpstreamIssuer(args ...any) (string, string) {
	const key = "GetUpstreamIssuer"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.IssuerTableInfo.
			Select().
			Where(schema.Issuer.ID.Name+" = ?", nil).
			Where(orgIsExpr, nil).
			Where(schema.Issuer.Status.Name + " = " + externalStatus)
	})
}

// GetNextUpstreamIssuer returns SQL query to list the rows other orgs have
// of an upstream CA, oldest first: the first one keeps the CRL when a row
// is removed. The arguments are the key identifier and the ID of the row
// that goes.
func GetNextUpstreamIssuer(args ...any) (string, string) {
	const key = "GetNextUpstreamIssuer"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.IssuerTableInfo.
			Select().
			Where(schema.Issuer.Skid.Name+" = ?", nil).
			Where(schema.Issuer.ID.Name+" <> ?", nil).
			Where(schema.Issuer.Status.Name + " = " + externalStatus).
			OrderBy(schema.Issuer.ID.Name)
	})
}

// CountIssuersUnder returns SQL query to count the issuers of an org that
// are under an issuer, in the statuses that still answer for certificates:
// the rows with its key identifier as their IKID, and the rows whose chain
// or root has its certificate. The chain tells what the IKID does not: an
// issuer whose certificate names no authority key, and one whose parent has
// no row of its own, are under the CAs above them all the same. The
// arguments are the org, the key identifier, the ID of the issuer itself
// (a root names its own key), the array of statuses and the PEM of the
// certificate, without surrounding space: the rows hold the same encoding
// of a certificate, so its text is looked for.
func CountIssuersUnder() string {
	return "SELECT COUNT(*) FROM " + schema.IssuerTableInfo.SchemaName +
		" WHERE " + schema.Issuer.OrgID.Name + " = $1" +
		" AND " + schema.Issuer.ID.Name + " <> $3" +
		" AND " + schema.Issuer.Status.Name + " = ANY($4)" +
		" AND (" + schema.Issuer.Ikid.Name + " = $2" +
		" OR POSITION($5::text IN " + schema.Issuer.ChainPem.Name + ") > 0" +
		" OR POSITION($5::text IN " + schema.Issuer.RootPem.Name + ") > 0)"
}

// SetUpstreamCrlNumber returns SQL query to record the number of an
// imported CRL on the rows every org has of the upstream CA. The arguments
// are the number and the key identifier.
func SetUpstreamCrlNumber() string {
	return "UPDATE " + schema.IssuerTableInfo.SchemaName +
		" SET " + schema.Issuer.CrlNumber.Name + " = $1" +
		" WHERE " + schema.Issuer.Skid.Name + " = $2" +
		" AND " + schema.Issuer.Status.Name + " = " + externalStatus
}

// SyncUpstreamCrlNumber returns SQL query to give the new row of an upstream
// CA the number of the CRL the deployment has of it. The argument is the
// issuer ID.
func SyncUpstreamCrlNumber() string {
	return "UPDATE " + schema.IssuerTableInfo.SchemaName + " i" +
		" SET " + schema.Issuer.CrlNumber.Name + " = c." + schema.Crl.CrlNumber.Name +
		" FROM " + schema.CrlTableInfo.SchemaName + " c" +
		" WHERE i." + schema.Issuer.ID.Name + " = $1" +
		" AND c." + schema.Crl.Ikid.Name + " = i." + schema.Issuer.Skid.Name
}

// MoveCrl returns SQL query to give the CRL of an upstream CA to the row of
// another org, when the row it belongs to is removed. The arguments are the
// new issuer ID, its org and project, the key identifier and the ID of the
// row that goes.
func MoveCrl() string {
	return "UPDATE " + schema.CrlTableInfo.SchemaName +
		" SET " + schema.Crl.IssuerID.Name + " = $1, " +
		schema.Crl.OrgID.Name + " = $2, " +
		schema.Crl.ProjectID.Name + " = $3" +
		" WHERE " + schema.Crl.Ikid.Name + " = $4" +
		" AND " + schema.Crl.IssuerID.Name + " = $5"
}

// GetLastCrl returns SQL query to find the last CRL that was imported for an
// upstream CA, served or not. The argument is the key identifier.
func GetLastCrl(args ...any) (string, string) {
	const key = "GetLastCrl"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		return schema.LastCrlTableInfo.
			Select().
			Where(schema.LastCrl.Ikid.Name+" = ?", nil)
	})
}

// SetLastCrl returns SQL query to record the last CRL that was imported for
// an upstream CA, and that its revoked issuers are to be reported: also when
// it is the same CRL again, since issuers can have come under the CA while
// the deployment had no CRL of it. The arguments are the key identifier, the
// number of the CRL, its time of issue and the SHA-256 of its PEM.
func SetLastCrl(args ...any) (string, string) {
	const key = "SetLastCrl"
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.LastCrlTableInfo.
			InsertInto().
			Clause("ON CONFLICT (" + schema.LastCrl.Ikid.Name + ") DO UPDATE SET " +
				schema.LastCrl.CrlNumber.Name + " = EXCLUDED." + schema.LastCrl.CrlNumber.Name + ", " +
				schema.LastCrl.ThisUpdate.Name + " = EXCLUDED." + schema.LastCrl.ThisUpdate.Name + ", " +
				schema.LastCrl.PemSha256.Name + " = EXCLUDED." + schema.LastCrl.PemSha256.Name + ", " +
				schema.LastCrl.ReportedNumber.Name + " = 0, " +
				schema.LastCrl.UpdatedAt.Name + " = " + exprNow)
		q.NewRow().
			Set(schema.LastCrl.Ikid.Name, nil).
			Set(schema.LastCrl.CrlNumber.Name, nil).
			Set(schema.LastCrl.ThisUpdate.Name, nil).
			Set(schema.LastCrl.PemSha256.Name, nil).
			SetExpr(schema.LastCrl.CreatedAt.Name, exprNow).
			SetExpr(schema.LastCrl.UpdatedAt.Name, exprNow)
		return q
	})
}

// ListUnreportedCrlsRequest defines request to list the stored CRLs of the
// upstream CAs, of every org, whose report is not complete: the issuers they
// revoke may not have been reported to their orgs. A CRL that revokes nothing
// is one of them until its report has said so.
type ListUnreportedCrlsRequest struct {
	// Limit specifies maximum number of records to return
	Limit uint32
	// Cursor specifies the position of the page, zero for the first
	Cursor Cursor
}

// QueryParams returns the query params builder
func (r *ListUnreportedCrlsRequest) QueryParams() xdb.QueryParams {
	b := xdb.NewQueryParams("ListUnreportedCrls")
	setPage(b, Limit(r.Limit), r.Cursor)
	return b
}

// unreportedCrlColumns are the columns of a model.UnreportedCrl
var unreportedCrlColumns = strings.Join([]string{
	schema.Crl.ID.Name,
	schema.Crl.Ikid.Name,
}, ", ")

// notReportedCrl is the filter of the CRLs whose report is not complete;
// only the imported ones have a row in last_crl
var notReportedCrl = "EXISTS (SELECT 1 FROM " + schema.LastCrlTableInfo.SchemaName + " l" +
	" WHERE l." + schema.LastCrl.Ikid.Name + " = " + schema.CrlTableInfo.SchemaName + "." + schema.Crl.Ikid.Name +
	" AND l." + schema.LastCrl.ReportedNumber.Name + " < " + schema.CrlTableInfo.SchemaName + "." + schema.Crl.CrlNumber.Name + ")"

// ListUnreportedCrls returns SQL query to list the stored CRLs of the
// upstream CAs whose report is not complete, newest first
func ListUnreportedCrls(args ...any) (string, string) {
	p := xdb.GetQueryParams(args...)
	key := p.Name()
	return xsql.Postgres.GetOrCreateQuery(key, func(name string) xsql.Builder {
		q := schema.CrlTableInfo.
			Select(unreportedCrlColumns).
			Where(notReportedCrl)
		pageByIDDesc(q, p)
		return q
	})
}

// IsCurrentCrl returns SQL query to tell whether an import of a CRL is the
// one the deployment serves. The arguments are the key identifier, the ID of
// the row and the number of the CRL.
func IsCurrentCrl() string {
	return "SELECT EXISTS (SELECT 1 FROM " + schema.CrlTableInfo.SchemaName +
		" WHERE " + schema.Crl.Ikid.Name + " = $1" +
		" AND " + schema.Crl.ID.Name + " = $2" +
		" AND " + schema.Crl.CrlNumber.Name + " = $3)"
}

// SetCrlReported returns SQL query to record that the report of the current
// CRL of an upstream CA is complete. The arguments are the key identifier and
// the number of the CRL.
func SetCrlReported() string {
	last := &schema.LastCrl
	return "UPDATE " + schema.LastCrlTableInfo.SchemaName +
		" SET " + last.ReportedNumber.Name + " = $2, " + last.UpdatedAt.Name + " = " + exprNow +
		" WHERE " + last.Ikid.Name + " = $1"
}
