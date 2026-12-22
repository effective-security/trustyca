package backend

import (
	"context"
	"crypto/x509"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/emptypb"
)

const (
	// revokedPageSize is the number of issuers read per query when the ones
	// an imported CRL revokes are reported
	revokedPageSize = 100
	// issuerKeyUpstreamMsg refuses an issuer with its key in the deployment
	// whose key identifier an org has as an upstream CA
	issuerKeyUpstreamMsg = "issuer key is registered as an upstream CA: the deployment imports its CRL and cannot also publish it"
	// issuerKeyFormerMsg refuses an issuer with the key of a CA that orgs had
	// as an upstream CA, with a CRL
	issuerKeyFormerMsg = "issuer key is the one of a former upstream CA: the deployment cannot continue the CRL it imported for it"
	// upstreamNotFoundMsg answers for a CRL of a CA that is no upstream CA
	// of the org, whether it is unknown or the upstream CA of another org
	upstreamNotFoundMsg = "no upstream CA of the org signed the CRL"
)

// upstreamIssuers returns the rows of the upstream CAs of an issuer row
// with its verified chain: the CAs above it, for the deployment to answer
// for when it has none of their keys (authorities.md section 9). A CA whose
// key identifier is not derived from its key is left out, and logged.
func upstreamIssuers(ctx context.Context, row *model.Issuer) ([]*model.Issuer, error) {
	rows, skipped, err := core.UpstreamIssuers(row)
	if err != nil {
		return nil, httperror.WrapWithCtx(ctx, err, "invalid issuer chain")
	}
	if len(skipped) > 0 {
		logger.ContextKV(ctx, xlog.NOTICE,
			"status", "upstream_skipped",
			"reason", "key_id_not_derived",
			"org_id", row.OrgID.UnderscoreString(),
			"issuer", row.Label,
			"subjects", strings.Join(skipped, "; "))
	}
	return rows, nil
}

// registerUpstream stores the upstream CAs of an issuer in the transaction
// of its operation and returns the rows it inserted
func registerUpstream(ctx context.Context, tx db.AuthorityTx, rows []*model.Issuer) ([]*model.Issuer, error) {
	if len(rows) == 0 {
		return nil, nil
	}
	inserted, err := tx.RegisterUpstreamIssuers(ctx, rows)
	if err != nil {
		if errors.Is(err, db.ErrUpstreamCertificate) {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists,
				"another certificate is registered for the key identifier of a CA above the issuer: the deployment serves one certificate for a key identifier")
		}
		return nil, httperror.WrapWithCtx(ctx, err, "failed to register the upstream CAs")
	}
	return inserted, nil
}

// upstreamRegistered records the upstream CAs the operation on an issuer
// registered, after it is committed
func (s *Service) upstreamRegistered(ctx context.Context, issuer *model.Issuer, rows []*model.Issuer) {
	if len(rows) == 0 {
		return
	}
	labels := make([]string, len(rows))
	for i, row := range rows {
		labels[i] = row.Label
		events.New(ctx, EventSource, pb.EventType_IssuerRegistered, "Upstream CA registered").
			Org(row.OrgID).
			Reference(row.ID).
			Description("upstream CA %q registered: issuer %q is under it", row.Subject, issuer.Label).
			Emit(s.orgs)
	}
	logger.ContextKV(ctx, xlog.NOTICE,
		"status", "upstream_registered",
		"org_id", issuer.OrgID.UnderscoreString(),
		"issuer", issuer.Label,
		"upstream", strings.Join(labels, ","))
}

// deleteUpstreamIssuer removes the row the org has of an upstream CA: an
// External issuer. While an issuer of the org is under it, it stays; the
// CRL the deployment serves for it stays while another org has it.
func (s *Service) deleteUpstreamIssuer(ctx context.Context, orgID xdb.ID, row *model.Issuer) (*emptypb.Empty, error) {
	deleted, err := s.db.DeleteUpstreamIssuer(ctx, orgID.UInt64(), row.ID.UInt64())
	if err != nil {
		switch {
		case xdb.IsNotFoundError(err):
			return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "issuer not found")
		case errors.Is(err, db.ErrIssuerInUse):
			return nil, preconditionFailed(ctx, "an issuer of the org is under the upstream CA: it is removed after them")
		}
		return nil, httperror.WrapWithCtx(ctx, err, "failed to delete issuer")
	}
	logger.ContextKV(ctx, xlog.NOTICE,
		"status", "upstream_deleted",
		"issuer_id", deleted.ID.UnderscoreString(),
		"org_id", deleted.OrgID.UnderscoreString(),
		"issuer", deleted.Label,
		"skid", deleted.Skid)
	events.New(ctx, EventSource, pb.EventType_IssuerDeleted, "Upstream CA deleted").
		Org(orgID).
		Reference(deleted.ID).
		Description("upstream CA %q deleted", deleted.Subject).
		Emit(s.orgs)
	return &emptypb.Empty{}, nil
}

// ImportCrl stores the CRL of an upstream CA of the org: a CA above one of
// its issuers whose key is not in the deployment (an External issuer). The
// tier that has the key signs the CRL, and it is carried here as a file;
// the deployment then serves it at the CRL address of the certificates that
// CA signed. The CRL names its issuer by its authority key identifier. It
// must be signed by the certificate the org has of that CA, be a complete
// and current CRL, and be newer than the one the deployment serves, with a
// greater number (core.UpstreamCrl). Orgs under the same upstream CA share
// its CRL: whichever imports a newer one, every one of them is served it.
// A CA that is unknown, or the upstream CA of another org only, is not
// found.
func (s *Service) ImportCrl(ctx context.Context, req *privpb.ImportCrlRequest) (*pb.CrlResponse, error) {
	if req == nil || strings.TrimSpace(req.Crl) == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing CRL")
	}
	orgID, err := s.scope.Org(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	crl, err := core.ParseCrl(req.Crl)
	if err != nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid CRL: %s", err.Error())
	}
	ikid := core.CrlIssuerKeyID(crl)
	if ikid == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid CRL: it has no authority key identifier")
	}
	row, err := s.db.GetOrgIssuerBySKID(ctx, orgID.UInt64(), ikid)
	if err != nil {
		if xdb.IsNotFoundError(err) {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, upstreamNotFoundMsg)
		}
		return nil, httperror.WrapWithCtx(ctx, err, "unable to find issuer")
	}
	err = s.scope.RowAccess(ctx, orgID, row.ProjectID, pb.CA_ImportCrl_FullMethodName, "issuer")
	if err != nil {
		return nil, err
	}
	if row.Status != pb.IssuerStatus_External {
		return nil, preconditionFailed(ctx, "the key of issuer %q is in the deployment: its CRL is published, not imported", row.Label)
	}
	current, err := s.db.GetCrl(ctx, ikid)
	if err != nil {
		if !xdb.IsNotFoundError(err) {
			return nil, httperror.WrapWithCtx(ctx, err, "unable to find CRL")
		}
		current = nil
	}
	m, err := core.UpstreamCrl(row, current, crl, time.Now().UTC())
	if err != nil {
		switch {
		case errors.Is(err, core.ErrCrlNotNewer):
			return nil, preconditionFailed(ctx, "%s", err.Error())
		case errors.Is(err, core.ErrInvalidCrl):
			return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid CRL: %s", err.Error())
		}
		// the row of the upstream CA is at fault, not the request
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "verify_crl",
			"issuer_id", row.ID.UnderscoreString(),
			"issuer", row.Label,
			"err", err.Error())
		return nil, httperror.NewGrpcFromCtx(ctx, codes.Internal, "unable to verify CRL")
	}
	stored, err := s.db.ImportCrl(ctx, m)
	if err != nil {
		var stale *db.StaleCrlError
		switch {
		case errors.As(err, &stale):
			// another import stored a newer one since the check, or none is
			// stored and the CRL is older than the last one the CA had here,
			// which no other answer shows
			return nil, preconditionFailed(ctx, "the CRL is not newer than the last one imported for the CA: number %d, issued %s",
				stale.CrlNumber, stale.ThisUpdate.UTC().Format(time.RFC3339))
		case errors.Is(err, db.ErrIssuerKeyConflict):
			return nil, preconditionFailed(ctx, "the key of the CA is in the deployment: its CRL is published, not imported")
		case xdb.IsNotFoundError(err):
			return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, upstreamNotFoundMsg)
		}
		return nil, httperror.WrapWithCtx(ctx, err, "failed to import CRL")
	}
	logger.ContextKV(ctx, xlog.NOTICE,
		"status", "crl_imported",
		"issuer_id", row.ID.UnderscoreString(),
		"org_id", orgID.UnderscoreString(),
		"issuer", row.Label,
		"ikid", stored.Ikid,
		"crl_number", stored.CrlNumber,
		"entries", len(crl.RevokedCertificateEntries),
		"next_update", stored.NextUpdate.UTC().Format(time.RFC3339))
	events.New(ctx, EventSource, pb.EventType_CrlImported, "CRL imported").
		Org(orgID).
		Reference(stored.ID).
		Description("CRL %d of upstream CA %q imported", stored.CrlNumber, row.Subject).
		Emit(s.orgs)
	s.reportRevokedIssuers(ctx, row, stored.CrlNumber, crl)
	return &pb.CrlResponse{
		Crl: upstreamCrlPb(stored, row),
	}, nil
}

// reportRevokedIssuers tells the orgs whose issuers the imported CRL of an
// upstream CA revokes, with an event each and a warning in the log: such an
// issuer keeps its status, and whether to archive it is up to its org. Each
// import reports the ones that are still in use. The org that imported the
// CRL may be another one, so the event names no actor and the answer of the
// import says nothing about them. The CRL is stored by now and is not
// imported twice: a failure is logged and does not fail the import, and the
// end of the request does not stop the report.
func (s *Service) reportRevokedIssuers(ctx context.Context, upstream *model.Issuer, crlNumber int64, crl *x509.RevocationList) {
	if len(crl.RevokedCertificateEntries) == 0 {
		return
	}
	failed := func(err error) {
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "revoked_issuers",
			"ikid", upstream.Skid,
			"crl_number", crlNumber,
			"err", err.Error())
	}
	revocations, err := core.NewRevocations(upstream, crl)
	if err != nil {
		failed(err)
		return
	}
	req := &query.ListSignedIssuersRequest{
		Issuer:        upstream.Subject,
		SerialNumbers: revocations.Serials(),
		Statuses:      core.RevocableStatuses,
		Limit:         revokedPageSize,
	}
	for more := true; more; {
		more, err = s.reportRevokedPage(ctx, upstream, crlNumber, revocations, req)
		if err != nil {
			failed(err)
		}
	}
}

// reportRevokedPage reports the revoked issuers of a page and moves the
// request to the next one, if there is one. Every org under an upstream CA
// has a row of it, so the time limit is that of a page and the events are
// written one by one. The error is that of the list or of the rows that do
// not parse; an event that is not written is logged with its org.
func (s *Service) reportRevokedPage(ctx context.Context, upstream *model.Issuer, crlNumber int64, revocations *core.Revocations, req *query.ListSignedIssuersRequest) (bool, error) {
	pageCtx, cancel := detached(ctx)
	defer cancel()

	page, err := s.db.ListSignedIssuers(pageCtx, req)
	if err != nil {
		return false, errors.WithMessage(err, "unable to list issuers")
	}
	revoked, failed := revocations.Issuers(page.Rows)
	for _, r := range revoked {
		issuer := r.Issuer
		logger.ContextKV(ctx, xlog.WARNING,
			"status", "issuer_revoked",
			"org_id", issuer.OrgID.UnderscoreString(),
			"issuer_id", issuer.ID.UnderscoreString(),
			"issuer", issuer.Label,
			"serial", issuer.SerialNumber,
			"ikid", upstream.Skid,
			"crl_number", crlNumber,
			"revocation_reason", r.Reason.String())
		// no caller identity: the actor can be of another org. No reference:
		// the one of this event type is a certificate record, and an issuer
		// has none
		evt := events.New(context.Background(), EventSource, pb.EventType_CertificateRevoked, "Issuer revoked by the CA above it").
			Org(issuer.OrgID).
			Project(issuer.ProjectID).
			Description("issuer %q is still %s, and CRL %d of %q revokes its certificate since %s: %s",
				issuer.Label, issuer.Status.String(), crlNumber, upstream.Subject,
				r.RevokedAt.Format(time.RFC3339), r.Reason.String()).
			Model()
		_, err = s.orgs.CreateEvent(pageCtx, evt)
		if err != nil {
			// the org was not told: the log names it
			logger.ContextKV(ctx, xlog.ERROR,
				"reason", "revoked_issuer_event",
				"org_id", issuer.OrgID.UnderscoreString(),
				"issuer_id", issuer.ID.UnderscoreString(),
				"crl_number", crlNumber,
				"err", err.Error())
		}
	}
	if !page.HasNextPage {
		return false, failed
	}
	req.Cursor, err = query.ParseCursor(page.Cursor)
	if err != nil {
		return false, errors.Join(failed, err)
	}
	return true, failed
}

// upstreamCrlPb returns the CRL of an upstream CA as an org under it reads
// it: the CRL is one row of the deployment, which names the org that
// imported the first one, so the answer names the row the caller's org has
// of the upstream CA instead
func upstreamCrlPb(crl *model.Crl, row *model.Issuer) *pb.Crl {
	res := crl.Pb()
	res.OrgID = row.OrgID.String()
	res.IssuerID = row.ID.String()
	return res
}
