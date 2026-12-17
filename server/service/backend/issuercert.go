package backend

import (
	"context"

	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/emptypb"
)

// SignIssuerCertificate signs the request of a subordinate CA whose key is
// outside the scope with a CA profile of an Active issuer of the org: the
// signing step between two tiers (Documentation/design/authorities.md
// section 4.2). It makes no key. The request must be signed by its own key
// and, when the caller gives the digest the people of the subordinate tier
// read out, have it; the chain of the signing issuer must leave room for a
// subordinate with the path length of the profile. The certificate is
// recorded with its issue event, in one transaction, in the scope of the
// signing issuer: it is listed there, and revoking it puts it on the CRL
// of that issuer. The answer is what ActivateIssuer takes. Where the
// approval policy of the scope of the signing issuer asks for two or more
// approvals the call is refused: the request is the operation of a
// ceremony.
func (s *Service) SignIssuerCertificate(ctx context.Context, req *privpb.SignIssuerCertificateRequest) (*pb.IssuerCertificateResponse, error) {
	op, err := s.prepareSignIssuerCertificate(ctx, req)
	if err != nil {
		return nil, err
	}
	res, err := s.direct(ctx, op)
	if err != nil {
		return nil, err
	}
	return res.issuerCertificate, nil
}

// DeleteIssuer removes a Pending issuer of the org: the request that was
// never signed is given up. The row goes first, with the status as a
// condition, so an issuer activated in the meantime is kept; then its key
// is destroyed in its provider, and its label is free again. A key the
// provider does not destroy does not bring the row back: the failure is
// logged and the event of the deletion says that the key is left. An issuer
// that was ever Active is never deleted: UpdateIssuer archives and destroys
// it. An External issuer, the row of an upstream CA, has no key here and is
// removed once no issuer of the org is under it (deleteUpstreamIssuer).
// A request that names a project deletes an issuer of that project only.
func (s *Service) DeleteIssuer(ctx context.Context, req *privpb.DeleteIssuerRequest) (*emptypb.Empty, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	err := s.requireCA(ctx)
	if err != nil {
		return nil, err
	}
	orgID, err := s.scope.Org(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	projectID, err := s.scope.RequestProject(ctx, orgID, req.ProjectID)
	if err != nil {
		return nil, err
	}
	row, err := s.scope.Issuer(ctx, orgID, projectID, req.ID, pb.CA_DeleteIssuer_FullMethodName)
	if err != nil {
		return nil, err
	}
	if row.Status == pb.IssuerStatus_External {
		return s.deleteUpstreamIssuer(ctx, orgID, row)
	}
	if row.Status != pb.IssuerStatus_Pending {
		return nil, preconditionFailed(ctx, "issuer is not pending: an issuer that was active is archived, then destroyed")
	}
	deleted, err := s.db.DeletePendingIssuer(ctx, orgID.UInt64(), row.ID.UInt64())
	if err != nil {
		if xdb.IsNotFoundError(err) {
			// activated, or deleted, since it was read
			return nil, preconditionFailed(ctx, "issuer is not pending")
		}
		return nil, httperror.WrapWithCtx(ctx, err, "failed to delete issuer")
	}
	evt := events.New(ctx, EventSource, pb.EventType_IssuerDeleted, "Issuer deleted").
		Org(orgID).
		Project(deleted.ProjectID).
		Reference(deleted.ID).
		Description("pending issuer %q deleted with its key", deleted.Label)
	err = s.registry.Keys().Destroy(ctx, deleted)
	if err != nil {
		// the row is gone, so nothing references the key: the operator
		// removes it from the provider, and the record says so
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "destroy_key",
			"issuer_id", deleted.ID.UnderscoreString(),
			"key_provider", deleted.KeyProvider,
			"err", err.Error())
		evt.Description("pending issuer %q deleted; its key was not destroyed and is left in the key provider %q",
			deleted.Label, deleted.KeyProvider)
	}
	s.registry.InvalidateIssuer(deleted)
	logger.ContextKV(ctx, xlog.NOTICE,
		"status", "issuer_deleted",
		"issuer_id", deleted.ID.UnderscoreString(),
		"org_id", deleted.OrgID.UnderscoreString(),
		"project_id", deleted.ProjectID.UnderscoreString(),
		"issuer", deleted.Label,
		"skid", deleted.Skid,
		"key_provider", deleted.KeyProvider)
	evt.Emit(s.orgs)
	return &emptypb.Empty{}, nil
}
