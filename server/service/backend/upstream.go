package backend

import (
	"context"
	"slices"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/emptypb"
)

const (
	// issuerKeyUpstreamMsg refuses an issuer with its key in the deployment
	// whose key identifier an org has as an upstream CA
	issuerKeyUpstreamMsg = "issuer key is registered as an upstream CA: the deployment imports its CRL and cannot also publish it"
	// issuerKeyTakenMsg refuses an issuer with the key of another issuer
	issuerKeyTakenMsg = "issuer key is already registered"
	// upstreamCertificateMsg refuses a CA above an issuer whose key, or
	// whose key identifier, has another certificate here
	upstreamCertificateMsg = "another certificate is registered for the key of a CA above the issuer: the deployment serves one certificate for a key and for a key identifier"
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
		return nil, shared.CallError(ctx, err, "invalid issuer chain")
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

// issuerKeyTaken reports the refusal of an issuer whose key another issuer
// has: by its key identifier, or by the key itself under an identifier of
// another method, which a certificate that was signed elsewhere may have
func issuerKeyTaken(err error) bool {
	return db.IsUniqueViolation(err, db.UniqueIssuerSkid) || db.IsUniqueViolation(err, db.UniqueIssuerSpki)
}

// lockIssuerKeys takes the locks of the keys of an issuer and of its upstream
// CAs together, first in the transaction of the operation that registers
// them: taken by each registration apart, the locks of two operations that
// need the same keys are asked for in two orders, and the database ends one
// of the operations (db.LockIssuerKeys). An issuer with no upstream CA takes
// its locks when it is registered.
func lockIssuerKeys(ctx context.Context, tx db.AuthorityTx, row *model.Issuer, upstream []*model.Issuer) error {
	if len(upstream) == 0 {
		return nil
	}
	err := tx.LockIssuerKeys(ctx, slices.Concat([]*model.Issuer{row}, upstream))
	if err != nil {
		return shared.CallError(ctx, err, "failed to lock the keys of the issuer")
	}
	return nil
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
			return nil, httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists, upstreamCertificateMsg)
		}
		return nil, shared.CallError(ctx, err, "failed to register the upstream CAs")
	}
	return inserted, nil
}

// checkNotRevoked refuses an issuer whose certificate, or the one of a CA
// above it, a CRL the deployment serves revokes: relying parties refuse what
// it would sign. The prepare functions of ImportIssuer and ActivateIssuer
// check it for the direct call and when a ceremony is created and executed,
// and the operation again on its transaction, after registerUpstream took the
// locks of the CAs above the issuer: a CRL that was imported in the meantime
// is seen, and one that is imported after the commit reports the certificate
// it lists: the one of the issuer, or the row its org has of a CA above it
// (core.RevocationReporter says which CA has no row).
func checkNotRevoked(ctx context.Context, reader core.CrlReader, row *model.Issuer) error {
	revocation, err := core.FindChainRevocation(ctx, reader, row)
	if err != nil {
		return shared.CallError(ctx, err, "unable to check the revocation of the issuer")
	}
	if revocation == nil {
		return nil
	}
	what := "certificate of the issuer"
	if !revocation.IsIssuer {
		what = "certificate of a CA above the issuer"
	}
	return preconditionFailed(ctx, "the %s is revoked: CRL %d of %q lists %q since %s: %s",
		what, revocation.CrlNumber, revocation.Issuer, revocation.Subject,
		revocation.RevokedAt.Format(time.RFC3339), revocation.Reason.String())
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
		case db.IsNotFound(err):
			return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "issuer not found")
		case errors.Is(err, db.ErrIssuerInUse):
			return nil, preconditionFailed(ctx, "an issuer of the org is under the upstream CA: it is removed after them")
		}
		return nil, shared.CallError(ctx, err, "failed to delete issuer")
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
		if db.IsNotFound(err) {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, upstreamNotFoundMsg)
		}
		return nil, shared.CallError(ctx, err, "unable to find issuer")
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
		if !db.IsNotFound(err) {
			return nil, shared.CallError(ctx, err, "unable to find CRL")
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
		case db.IsNotFound(err):
			return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, upstreamNotFoundMsg)
		}
		return nil, shared.CallError(ctx, err, "failed to import CRL")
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
	// the CRL is stored: the report does not fail the import, and does not end
	// with the request. The org that imported the CRL may be another one, so
	// the answer says nothing about the issuers it revokes
	s.reporter.Report(ctx, row, stored, crl)
	return &pb.CrlResponse{
		Crl: upstreamCrlPb(stored, row),
	}, nil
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
