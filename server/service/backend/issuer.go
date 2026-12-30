package backend

import (
	"context"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"google.golang.org/grpc/codes"
)

// authorityProfile is the profile the authority signs with
type authorityProfile = authority.CertProfile

// issuerTransitions lists the lifecycle status an issuer may move to from
// its current one: Active -> Archived -> Destroyed
var issuerTransitions = map[pb.IssuerStatus_Enum]pb.IssuerStatus_Enum{
	pb.IssuerStatus_Active:   pb.IssuerStatus_Archived,
	pb.IssuerStatus_Archived: pb.IssuerStatus_Destroyed,
}

// RegisterIssuer creates an issuer of the org (DESIGN.md section 5.2): a
// self-signed root when the type is Root, an issuer signed by the parent
// when ParentID is set, otherwise a Pending issuer with its CSR. The key is
// generated in the key provider the request names, or in the first one that
// admits the org and takes the type, and never leaves it; a software key is
// stored wrapped. Where the approval policy of the scope asks for two or
// more approvals the call is refused: the request is the operation of a
// ceremony (CreateCeremony).
func (s *Service) RegisterIssuer(ctx context.Context, req *privpb.RegisterIssuerRequest) (*pb.Issuer, error) {
	op, err := s.prepareRegisterIssuer(ctx, req)
	if err != nil {
		return nil, err
	}
	res, err := s.direct(ctx, op)
	if err != nil {
		return nil, err
	}
	return res.issuer, nil
}

// ImportIssuer registers an issuer from an existing certificate and key:
// a key in a crypto provider by its URI, or a PEM key that is stored
// wrapped. The chain must verify to the given or the self-signed root.
// Where the approval policy of the scope asks for two or more approvals the
// call is refused: the request is the operation of a ceremony.
func (s *Service) ImportIssuer(ctx context.Context, req *privpb.ImportIssuerRequest) (*pb.Issuer, error) {
	op, err := s.prepareImportIssuer(ctx, req)
	if err != nil {
		return nil, err
	}
	res, err := s.direct(ctx, op)
	if err != nil {
		return nil, err
	}
	return res.issuer, nil
}

// ActivateIssuer sets the externally signed certificate of a Pending
// issuer of the org and activates it; the certificate must be for the key
// of the issuer and its chain must verify. A request that names a project
// activates an issuer of that project only. Where the approval policy of
// the scope of the issuer asks for two or more approvals the call is
// refused: the request is the operation of a ceremony.
func (s *Service) ActivateIssuer(ctx context.Context, req *privpb.ActivateIssuerRequest) (*pb.Issuer, error) {
	op, err := s.prepareActivateIssuer(ctx, req)
	if err != nil {
		return nil, err
	}
	res, err := s.direct(ctx, op)
	if err != nil {
		return nil, err
	}
	return res.issuer, nil
}

// UpdateIssuer replaces the runtime settings of an issuer of the org, or
// moves it along its lifecycle: Active to Archived, Archived to Destroyed.
// Destroying an issuer removes its key from the crypto provider before the
// status is committed, and clears a wrapped software key. A provider that
// does not remove the key fails the request and the issuer stays Archived:
// as a precondition with the reason when the provider refuses or the
// deployment does not have it, else as Unavailable (keyRemovalError). A key
// that the provider has no more counts as removed, so the request is
// repeated. Where the provider removes no keys, or the request leaves the key
// (LeaveKey: the provider is not asked), the issuer is Destroyed and the
// event says that the key is left. A request that names a project changes an issuer of that project only. The destruction
// is under the approval policy of the scope of the issuer: where it asks
// for two or more approvals the call is refused, and the request is the
// operation of a ceremony. The settings and the archival are not, but no
// profile of the org changes until they are stored.
func (s *Service) UpdateIssuer(ctx context.Context, req *privpb.UpdateIssuerRequest) (*pb.Issuer, error) {
	op, err := s.prepareUpdateIssuer(ctx, req)
	if err != nil {
		return nil, err
	}
	var res *operationResult
	if op.destroys() {
		res, err = s.direct(ctx, op)
	} else {
		err = s.authorityTx(ctx, op.row.OrgID, false, func(tx db.AuthorityTx) (err error) {
			res, err = op.run(ctx, tx)
			return err
		})
		if err == nil {
			res.afterCommit()
		}
	}
	if err != nil {
		return nil, err
	}
	return res.issuer, nil
}

// parentIssuer resolves the parent of a new issuer of the scope with the CA
// profile it signs with: an Active issuer visible from the scope, org-wide
// or of the same project as the new issuer (DESIGN.md section 6). An issuer
// of another org or project is not found: its key is in another scope, and
// it signs the request of a Pending issuer (SignIssuerCertificate). The
// profile is resolved in the scope of the parent and must be a CA profile.
func (s *Service) parentIssuer(ctx context.Context, orgID, projectID xdb.ID, parentID, profile string) (*core.Resolution, error) {
	parent, err := s.parentRow(ctx, orgID, projectID, parentID, pb.CA_RegisterIssuer_FullMethodName)
	if err != nil {
		return nil, err
	}
	if parent.Status != pb.IssuerStatus_Active {
		return nil, preconditionFailed(ctx, "parent issuer is not active")
	}
	res, err := s.resolveIssuer(ctx, parent, profile)
	if err != nil {
		return nil, err
	}
	if !res.Profile.CAConstraint.IsCA {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "profile %q is not a CA profile", profile)
	}
	return res, nil
}

// caProfile returns the CA profile of the scope a root signs itself with
func (s *Service) caProfile(ctx context.Context, orgID, projectID xdb.ID, label string) (*authorityProfile, error) {
	row, err := s.registry.FindProfile(ctx, orgID, projectID, label)
	if err != nil {
		if errors.Is(err, core.ErrProfileNotFound) {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "profile not found: %s", label)
		}
		return nil, shared.CallError(ctx, err, "unable to find profile")
	}
	// the row is the registry's, shared with other requests
	profile, err := core.AuthorityProfile(row)
	if err != nil {
		return nil, shared.CallError(ctx, err, "invalid profile")
	}
	if !profile.CAConstraint.IsCA {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "profile %q is not a CA profile", label)
	}
	return profile, nil
}

// issuerError maps a failure to create an issuer: a signing error the
// request causes is the client's, any other is the server's
func (s *Service) issuerError(ctx context.Context, err error) error {
	if isSignRequestError(err) || errors.Is(err, core.ErrSoftwareKeysDisabled) || errors.Is(err, core.ErrOCSPSignerRequired) {
		return httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "failed to create issuer: %s", err.Error())
	}
	logger.ContextKV(ctx, xlog.ERROR,
		"reason", "create_issuer",
		"err", err.Error())
	return signingError(ctx, err, "failed to create issuer")
}

// issuerKeyError maps a failure to import or activate an issuer: its
// certificate or its key URI is the client's, and a key provider that fails is
// not. What the provider said is logged, and not returned.
func (s *Service) issuerKeyError(ctx context.Context, err error, msg string) error {
	if !core.IsProviderError(err) {
		return httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "%s: %s", msg, err.Error())
	}
	logger.ContextKV(ctx, xlog.ERROR,
		"reason", "issuer_key",
		"err", err.Error())
	return httperror.NewGrpcFromCtx(ctx, codes.Internal, "%s: the key provider does not give the key", msg)
}

// registerIssuer inserts a root and its anchor together.
func registerIssuer(ctx context.Context, tx db.AuthorityTx, row *model.Issuer) (*model.Issuer, error) {
	// a root is self-signed, never Pending, so it has its certificate
	var anchor *model.RootCertificate
	if row.Type == pb.AuthorityType_Root {
		crt, err := certutil.ParseFromPEM([]byte(row.Pem))
		if err != nil {
			return nil, shared.CallError(ctx, err, "invalid issuer certificate")
		}
		anchor = model.NewRootCertificate(crt, row.OrgID, pb.Trust_Private, row.Pem)
	}
	registered, err := tx.RegisterIssuer(ctx, row, anchor)
	if err != nil {
		switch {
		case db.IsUniqueViolation(err, db.UniqueIssuerLabel):
			return nil, labelTaken(ctx, row.Label)
		case issuerKeyTaken(err):
			return nil, httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists, issuerKeyTakenMsg)
		case errors.Is(err, db.ErrIssuerKeyConflict):
			return nil, httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists, issuerKeyUpstreamMsg)
		case errors.Is(err, db.ErrFormerUpstream):
			return nil, httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists, issuerKeyFormerMsg)
		case errors.Is(err, db.ErrRootConflict):
			return nil, httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists, "root certificate is registered in another scope")
		}
		return nil, shared.CallError(ctx, err, "failed to register issuer")
	}
	return registered, nil
}

// GetIssuer returns an issuer of the org by ID, by label resolved in the
// project then in the org, or by IKID. An issuer found by ID or IKID must
// be of a project the caller can read, or org-wide (tenantScope.RowAccess).
func (s *Service) GetIssuer(ctx context.Context, req *privpb.GetIssuerRequest) (*pb.Issuer, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	orgID, err := s.scope.Org(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	var row *model.Issuer
	switch {
	case req.ID != "":
		row, err = s.scope.Issuer(ctx, orgID, xdb.ID(0), req.ID, pb.CA_GetIssuer_FullMethodName)
	case req.Label != "":
		var projectID xdb.ID
		projectID, err = s.scope.Project(ctx, orgID, req.ProjectID)
		if err != nil {
			return nil, err
		}
		row, err = s.scope.IssuerByLabel(ctx, orgID, projectID, req.Label)
	case req.IKID != "":
		// the issuer of the org: orgs under the same upstream CA have a
		// row of it each
		row, err = s.db.GetOrgIssuerBySKID(ctx, orgID.UInt64(), req.IKID)
		if err != nil {
			if db.IsNotFound(err) {
				return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "issuer not found")
			}
			return nil, shared.CallError(ctx, err, "unable to find issuer")
		}
		row, err = s.scope.VisibleIssuer(ctx, orgID, row, pb.CA_GetIssuer_FullMethodName)
	default:
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "issuer ID, label or IKID is required")
	}
	if err != nil {
		return nil, err
	}
	return s.issuerPb(ctx, row)
}

// ListIssuers returns the issuers of the org, newest first; a project
// limits the result to its own issuers. Without a project, a member with
// project grants only lists the org-wide issuers and those of its projects.
// IDs and IKIDs (the key identifiers the certificates carry) narrow the
// list to the issuers of a page of certificates, at most maxListKeys each;
// an issuer outside the scope is not returned.
func (s *Service) ListIssuers(ctx context.Context, req *privpb.ListIssuersRequest) (*pb.IssuersResponse, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	orgID, err := s.scope.Org(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	projectID, err := s.scope.Project(ctx, orgID, req.ProjectID)
	if err != nil {
		return nil, err
	}
	cursor, err := query.ListCursor(ctx, req.Cursor, query.ParseCursor)
	if err != nil {
		return nil, err
	}
	ids, err := parseIDs(ctx, req.IDs, "issuer IDs")
	if err != nil {
		return nil, err
	}
	ikids, err := listKeys(ctx, req.IKIDs, "IKIDs")
	if err != nil {
		return nil, err
	}
	q := &query.ListIssuersRequest{
		OrgID:     orgID.UInt64(),
		ProjectID: projectID.UInt64(),
		Status:    req.Status,
		Type:      req.Type,
		IDs:       ids,
		IKIDs:     ikids,
		Limit:     query.Limit(req.Limit),
		Cursor:    cursor,
	}
	if projectID.IsZero() {
		q.ProjectIDs, err = s.scope.ListProjects(ctx, orgID)
		if err != nil {
			return nil, err
		}
	}
	res, err := s.db.ListIssuers(ctx, q)
	if err != nil {
		return nil, shared.CallError(ctx, err, "failed to list issuers")
	}
	list, err := res.Pb()
	if err != nil {
		return nil, shared.CallError(ctx, err, "invalid issuer config")
	}
	list.URLsUnchecked = !s.setUnlistedURLs(list.Issuers...)
	return list, nil
}

// parentRow requires access to the signing scope as well as the child.
func (s *Service) parentRow(ctx context.Context, orgID, projectID xdb.ID, parentID, method string) (*model.Issuer, error) {
	id, err := parseID(ctx, parentID, "parent ID")
	if err != nil {
		return nil, err
	}
	parent, err := s.db.GetIssuer(ctx, id.UInt64())
	if err != nil {
		if db.IsNotFound(err) {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "parent issuer not found")
		}
		return nil, shared.CallError(ctx, err, "unable to find parent issuer")
	}
	if parent.OrgID.UInt64() != orgID.UInt64() {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "parent issuer not found")
	}
	if !parent.ProjectID.IsZero() && parent.ProjectID.UInt64() != projectID.UInt64() {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "parent issuer not found")
	}
	if parent.ProjectID.UInt64() != projectID.UInt64() {
		if err := s.scope.RowAccess(ctx, orgID, parent.ProjectID, method, "parent issuer"); err != nil {
			return nil, err
		}
	}
	return parent, nil
}
