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
	"github.com/effective-security/xpki/v2/certutil"
)

// RegisterIssuer inserts an issuer that has its key in the deployment. A
// Pending issuer carries its CSR, any other status its certificate; the
// label has one Pending and one Active issuer in its scope, and the SKID
// and the key (spki_sha256) are each unique among the issuers with a key:
// one issuer has a key, whatever identifier a certificate gives it.
// A key or a key identifier that an org has as an upstream CA fails with
// ErrIssuerKeyConflict, and a key identifier of a former upstream CA with
// an imported CRL with ErrFormerUpstream; the row of an upstream CA is
// stored by RegisterUpstreamIssuers. A root issuer requires its anchor, its own
// certificate as a trust anchor of its org, which is registered as
// RegisterRoot does in the transaction of the insert, so a root issuer is
// never stored without it; any other issuer takes none. An anchor
// registered in another scope fails both with ErrRootConflict.
func (p *Provider) RegisterIssuer(ctx context.Context, m *model.Issuer, anchor *model.RootCertificate) (*model.Issuer, error) {
	im := *m
	if im.ID.IsZero() {
		im.ID = p.NextID()
	}
	if im.Status == pb.IssuerStatus_External {
		return nil, errors.New("invalid issuer status: an upstream CA is stored with the issuer under it")
	}

	err := validateRow(&im)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	isRoot := im.Type == pb.AuthorityType_Root
	switch {
	case !isRoot && anchor != nil:
		return nil, errors.New("only a root issuer has an anchor")
	case isRoot && anchor == nil:
		return nil, errors.New("a root issuer requires its anchor")
	case isRoot:
		err = checkAnchor(&im, anchor)
		if err != nil {
			return nil, err
		}
	}

	defer DbMeasureSince(time.Now())

	return withAuthorityWrite(ctx, p, func(tx *Provider) (*model.Issuer, error) {
		err := tx.checkIssuerKey(ctx, &im)
		if err != nil {
			return nil, err
		}
		res, err := tx.registerIssuer(ctx, &im)
		if err != nil {
			return nil, err
		}
		if anchor != nil {
			_, err = tx.RegisterRoot(ctx, anchor)
			if err != nil {
				return nil, errors.WithMessage(err, "unable to register root")
			}
		}
		return res, nil
	})
}

// checkAnchor verifies that anchor is the certificate of the root issuer im
// in its org. The identity columns of the anchor are set by the caller, so
// they are compared with the ones its PEM derives, and the certificate of
// the PEM with the issuer's.
func checkAnchor(im *model.Issuer, anchor *model.RootCertificate) error {
	crt, err := certutil.ParseFromPEM([]byte(anchor.Pem))
	if err != nil {
		return errors.WithMessage(err, "invalid anchor certificate")
	}
	want := model.NewRootCertificate(crt, im.OrgID, anchor.Trust, anchor.Pem)
	same := want.Sha256 == im.Sha256 &&
		want.Skid == im.Skid &&
		anchor.OrgID.UInt64() == want.OrgID.UInt64() &&
		anchor.Sha256 == want.Sha256 &&
		anchor.Skid == want.Skid &&
		anchor.Subject == want.Subject &&
		anchor.NotBefore.UTC().Equal(want.NotBefore.UTC()) &&
		anchor.NotAfter.UTC().Equal(want.NotAfter.UTC())
	if !same {
		return errors.New("the anchor must be the certificate of the issuer in its org")
	}
	return nil
}

// registerIssuer inserts the validated issuer row
func (p *Provider) registerIssuer(ctx context.Context, im *model.Issuer) (*model.Issuer, error) {
	q, name := query.RegisterIssuer()
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Issuer](ctx, p, q,
		im.ID,
		im.OrgID,
		im.ProjectID,
		im.Label,
		im.Type,
		im.Status,
		im.ParentID,
		im.Skid,
		im.SpkiSha256,
		im.Ikid,
		im.SerialNumber,
		im.Subject,
		im.Issuer,
		im.Sha256,
		im.NotBefore,
		im.NotAfter,
		im.Pem,
		im.ChainPem,
		im.RootPem,
		im.CsrPem,
		im.KeyProviderID,
		im.KeyProvider,
		im.KeyID,
		im.KeyProtected,
		im.Config,
		im.CrlNumber,
		im.CrlSign,
		im.CaProfile,
	)
	if err != nil {
		p.CheckErrIDConflict(ctx, err, im.ID.UInt64())
		return nil, err
	}
	return res, nil
}

// UpdateIssuer changes the lifecycle status or the runtime settings of an
// issuer of the exact org scope; the Destroyed status also clears the
// protected key material. With a FromStatus, an issuer that has another status
// is not found. The config must be a pb.IssuerConfig document.
// Every update of the settings, the certificate or the status of an issuer,
// this one, ActivateIssuer and ArchiveIssuer, gives the row a greater
// updated_at than it had, whatever the order in which the transactions
// started. An update of its CRL number, or one that clears the key provider of
// a Destroyed issuer, leaves updated_at as it is.
func (p *Provider) UpdateIssuer(ctx context.Context, req *query.UpdateIssuerRequest) (*model.Issuer, error) {
	if req.ID == 0 {
		return nil, errors.New("issuer ID is required")
	}
	if req.Status == pb.IssuerStatus_Unknown && len(req.Config) == 0 {
		return nil, errors.New("no changes to update")
	}
	if len(req.Config) > 0 {
		// an unreadable config would fail every later read of the issuer
		err := pb.JsonUnmarshalOptions.Unmarshal(req.Config, new(pb.IssuerConfig))
		if err != nil {
			return nil, errors.WithMessage(err, "invalid config")
		}
	}

	qp := req.QueryParams()
	q, name := query.UpdateIssuer(qp)
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Issuer](ctx, p, q, qp.Args()...)
	if err != nil {
		return nil, query.NotFound(err, schema.IssuerTableInfo.Name, req.ID)
	}
	return res, nil
}

// ActivateIssuer sets the certificate columns of a Pending issuer from the
// model, clears its CSR and makes it Active. The issuer is reported as not
// found when it does not exist, is not Pending or is not of the model's org.
// A certificate whose key or key identifier an org has as an upstream CA
// fails with ErrIssuerKeyConflict, and one with the key identifier of a
// former upstream CA with an imported CRL with ErrFormerUpstream. The key
// of the row (spki_sha256) is set from the certificate, with its key
// identifier.
func (p *Provider) ActivateIssuer(ctx context.Context, m *model.Issuer) (*model.Issuer, error) {
	if m.ID.IsZero() {
		return nil, errors.New("issuer ID is required")
	}
	im := *m
	im.Status = pb.IssuerStatus_Active
	im.CsrPem = ""

	err := validateRow(&im)
	if err != nil {
		return nil, errors.WithStack(err)
	}

	q, name := query.ActivateIssuer()
	defer DbMeasureQuerySince(name, time.Now())

	return withAuthorityWrite(ctx, p, func(tx *Provider) (*model.Issuer, error) {
		err := tx.checkIssuerKey(ctx, &im)
		if err != nil {
			return nil, err
		}
		res, err := xdb.QueryRow[model.Issuer](ctx, tx, q,
			im.Skid,
			im.SpkiSha256,
			im.Ikid,
			im.SerialNumber,
			im.Subject,
			im.Issuer,
			im.Sha256,
			im.NotBefore,
			im.NotAfter,
			im.Pem,
			im.ChainPem,
			im.RootPem,
			im.CrlSign,
			pb.IssuerStatus_Active,
			im.ID,
			pb.IssuerStatus_Pending,
			im.OrgID,
		)
		if err != nil {
			return nil, query.NotFound(err, schema.IssuerTableInfo.Name, im.ID)
		}
		return res, nil
	})
}

// ArchiveIssuer moves an Active issuer of the org to Archived, for the issuer
// that replaces it. The issuer is reported as not found when it does not
// exist, is not Active or is not of the org: one that was archived or
// replaced in the meantime is not replaced again.
func (p *Provider) ArchiveIssuer(ctx context.Context, orgID, id uint64) (*model.Issuer, error) {
	q, name := query.SetIssuerStatus()
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Issuer](ctx, p, q, pb.IssuerStatus_Archived, id, pb.IssuerStatus_Active, orgID)
	if err != nil {
		return nil, query.NotFound(err, schema.IssuerTableInfo.Name, id)
	}
	return res, nil
}

// GetIssuer returns an issuer by ID
func (p *Provider) GetIssuer(ctx context.Context, id uint64) (*model.Issuer, error) {
	q, name := query.GetRowByID(&schema.IssuerTableInfo)
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Issuer](ctx, p, q, id)
	if err != nil {
		return nil, query.NotFound(err, schema.IssuerTableInfo.Name, id)
	}
	return res, nil
}

// FindIssuer returns the issuer of the exact scope and label: the org is
// required (query.ErrOrgRequired), a zero projectID is the org scope. Of the
// issuers that share the label it is the Active one, else the Pending one,
// else the newest. The resolution of a label through the scopes is the
// caller's.
func (p *Provider) FindIssuer(ctx context.Context, orgID, projectID uint64, label string) (*model.Issuer, error) {
	req := &query.FindIssuerRequest{
		OrgID:     orgID,
		ProjectID: projectID,
		Label:     label,
	}
	err := xdb.Validate(req)
	if err != nil {
		return nil, err
	}
	qp := req.QueryParams()
	q, name := query.FindIssuer(qp)
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Issuer](ctx, p, q, qp.Args()...)
	if err != nil {
		return nil, query.NotFound(err, schema.IssuerTableInfo.Name, fmt.Sprintf("%d/%d/%s", orgID, projectID, label))
	}
	return res, nil
}

// GetLabelIssuers returns the issuers that hold the label in the exact scope:
// the Active one, then the Pending one; empty when the label is free
func (p *Provider) GetLabelIssuers(ctx context.Context, orgID, projectID uint64, label string) (model.IssuerSlice, error) {
	req := &query.GetLabelIssuersRequest{
		OrgID:     orgID,
		ProjectID: projectID,
		Label:     label,
	}
	err := xdb.Validate(req)
	if err != nil {
		return nil, err
	}
	qp := req.QueryParams()
	q, name := query.GetLabelIssuers(qp)
	defer DbMeasureQuerySince(name, time.Now())

	rows, err := xdb.ExecuteListQuery[model.Issuer](ctx, p, q, qp.Args()...)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	return rows, nil
}

// ListResponderIssuers lists the issuers that have the profile of the scope and
// label of the request as their delegated OCSP responder, newest first: the
// profile of the org is the one of its projects without one of the label too. A
// Destroyed issuer and an upstream CA sign nothing and are not listed.
func (p *Provider) ListResponderIssuers(ctx context.Context, req *query.ListResponderIssuersRequest) (*model.ResponderIssuerResult, error) {
	err := xdb.Validate(req)
	if err != nil {
		return nil, err
	}
	qp := req.QueryParams()
	q, name := query.ListResponderIssuers(qp)
	defer DbMeasureQuerySince(name, time.Now())

	var rs model.ResponderIssuerResult
	err = xdb.ExecuteQueryWithCursor(ctx, p, responderIssuerCursor, &rs, q, qp)
	if err != nil {
		return nil, err
	}
	return &rs, nil
}

// responderIssuerCursor returns the cursor of the page after the row
func responderIssuerCursor(last *model.ResponderIssuer) string {
	return query.EncodeCursor(last.ID)
}

// GetIssuerBySKID returns the issuer by its Subject Key Identifier, which is
// the IKID of the certificates and CRLs it issued
func (p *Provider) GetIssuerBySKID(ctx context.Context, skid string) (*model.Issuer, error) {
	q, name := query.GetIssuerBySKID()
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Issuer](ctx, p, q, skid)
	if err != nil {
		return nil, query.NotFound(err, schema.IssuerTableInfo.Name, skid)
	}
	return res, nil
}

// CountIssuers counts the issuers of the org of the request by lifecycle
// status; a status without issuers has no entry
func (p *Provider) CountIssuers(ctx context.Context, req *query.CountIssuersRequest) (model.IssuerCounts, error) {
	err := xdb.Validate(req)
	if err != nil {
		return nil, err
	}
	qp := req.QueryParams()
	q, name := query.CountIssuers(qp)
	defer DbMeasureQuerySince(name, time.Now())

	rows, err := xdb.ExecuteListQuery[model.StatusCount](ctx, p, q, qp.Args()...)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	res := make(model.IssuerCounts, len(rows))
	for _, row := range rows {
		res[pb.IssuerStatus_Enum(row.Status)] = uint64(row.Count)
	}
	return res, nil
}

// ListIssuers lists issuers, newest first; the request names its org scope
func (p *Provider) ListIssuers(ctx context.Context, req *query.ListIssuersRequest) (*model.IssuerResult, error) {
	err := xdb.Validate(req)
	if err != nil {
		return nil, err
	}
	qp := req.QueryParams()
	q, name := query.ListIssuers(qp)
	defer DbMeasureQuerySince(name, time.Now())

	var rs model.IssuerResult
	err = xdb.ExecuteQueryWithCursor(ctx, p, issuerCursor, &rs, q, qp)
	if err != nil {
		return nil, err
	}
	return &rs, nil
}

// issuerCursor returns the cursor of the page after the row
func issuerCursor(last *model.Issuer) string {
	return query.EncodeCursor(last.ID)
}

// DeletePendingIssuer deletes an issuer of the org that is still
// Pending and returns its row, with the reference to the key the caller
// destroys. The issuer is reported as not found when it does not exist, is
// not Pending or is not of the org: one that was activated is kept.
func (p *Provider) DeletePendingIssuer(ctx context.Context, orgID, id uint64) (*model.Issuer, error) {
	q, name := query.DeleteIssuerByStatus()
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Issuer](ctx, p, q, id, pb.IssuerStatus_Pending, orgID)
	if err != nil {
		return nil, query.NotFound(err, schema.IssuerTableInfo.Name, id)
	}
	return res, nil
}

// DeleteIssuer deletes an issuer of the org and its current CRL, and
// returns the number of deleted issuers.
// The certificates it issued are kept: the lifecycle of an issuer ends with
// the Destroyed status, deletion is for operators.
func (p *Provider) DeleteIssuer(ctx context.Context, orgID, id uint64) (int64, error) {
	q, name := query.DeleteRowByOrgAndID(&schema.IssuerTableInfo)
	defer DbMeasureQuerySince(name, time.Now())

	res, err := p.ExecContext(ctx, q, orgID, id)
	if err != nil {
		return 0, errors.WithStack(err)
	}
	return res.RowsAffected()
}
