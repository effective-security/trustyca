package backend

import (
	"context"
	"fmt"
	"strings"

	"github.com/effective-security/trustyca/privpb"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/emptypb"
)

// GetProfileTemplates returns the profile catalog of the deployment
// (ca.profile_catalog): the templates an org copies its profiles from with
// RegisterProfile. A template belongs to no org and signs nothing, so the
// answer is the same for every org, in the order of the template names; it
// is empty in a deployment without a catalog.
func (s *Service) GetProfileTemplates(ctx context.Context, req *privpb.GetProfileTemplatesRequest) (*pb.ProfileTemplatesResponse, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	err := s.requireCA(ctx)
	if err != nil {
		return nil, err
	}
	_, err = s.scope.listOrg(ctx, req.OrgID, "")
	if err != nil {
		return nil, err
	}
	return &pb.ProfileTemplatesResponse{
		Templates: s.registry.Catalog().Templates(),
	}, nil
}

// profileDefinition returns the definition a RegisterProfile request asks
// for: its Profile, or the copy of the template it names with the fields
// its Profile sets. Only the server says which template a profile came
// from.
func (s *Service) profileDefinition(ctx context.Context, req *privpb.RegisterProfileRequest) (*pb.CertProfile, error) {
	template := strings.TrimSpace(req.Template)
	if template == "" {
		if req.Profile == nil {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing profile")
		}
		req.Profile.Template = ""
		return req.Profile, nil
	}
	err := s.requireCA(ctx)
	if err != nil {
		return nil, err
	}
	def, err := s.registry.Catalog().Profile(template, req.Profile)
	if err != nil {
		if errors.Is(err, core.ErrTemplateNotFound) {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "profile template not found: %s", template)
		}
		return nil, shared.CallError(ctx, err, "unable to copy profile template")
	}
	return def, nil
}

// RegisterProfile creates a profile of the org or of the project, or
// replaces the one with the same label in the same scope. The profile is
// the definition of the request, or the copy of a template of the profile
// catalog with the fields the request sets; the copy is a row of the org,
// which a later change of the catalog does not touch. The profile is
// validated as the authority will sign with it, and its row as the DB
// validates it before it stores it (model.CertificateProfile.Validate: a
// definition with a NUL character is InvalidArgument); its issuer label binds it
// to an issuer of the org, or to any issuer that allows it. A definition that
// would take the delegated OCSP responder of an issuer is refused.
func (s *Service) RegisterProfile(ctx context.Context, req *privpb.RegisterProfileRequest) (*pb.CertProfile, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing profile")
	}
	def, err := s.profileDefinition(ctx, req)
	if err != nil {
		return nil, err
	}
	def.Label = strings.TrimSpace(def.Label)
	def.IssuerLabel = strings.TrimSpace(def.IssuerLabel)
	if def.Label == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing profile label")
	}
	if len(def.Label) > model.MaxLenForLabel {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid profile label length")
	}
	if def.IssuerLabel == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing issuer label")
	}
	if len(def.IssuerLabel) > model.MaxLenForLabel {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid issuer label length")
	}
	if _, err := pbconv.ProfileFromPb(def); err != nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "%s", err.Error())
	}
	orgID, err := s.scope.Org(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	projectID, err := s.scope.Project(ctx, orgID, req.ProjectID)
	if err != nil {
		return nil, err
	}

	m, err := model.NewCertificateProfile(orgID, projectID, def)
	if err == nil {
		// the row as the DB validates it before it stores it: a definition
		// that the database does not store is the request's to change
		err = m.Validate()
	}
	if err != nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "%s", err.Error())
	}
	// the change excludes the operations on the issuers of the org and the
	// other changes of its profiles: two of them do not take together the
	// responder that each of them alone would leave
	var res *model.CertificateProfile
	err = s.authorityTx(ctx, orgID, true, func(tx db.AuthorityTx) error {
		err := checkResponderIssuers(ctx, tx, orgID, projectID, def.Label, m)
		if err != nil {
			return err
		}
		res, err = tx.RegisterProfile(ctx, m)
		if err != nil {
			return shared.CallError(ctx, err, "failed to register profile")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.invalidateProfile(orgID, projectID, res.Label)
	logger.ContextKV(ctx, xlog.NOTICE,
		"status", "profile_registered",
		"profile_id", res.ID.UnderscoreString(),
		"org_id", res.OrgID.UnderscoreString(),
		"project_id", res.ProjectID.UnderscoreString(),
		"profile", res.Label,
		"issuer", res.IssuerLabel,
		"template", def.Template)
	description := fmt.Sprintf("profile %q registered for issuer %q", res.Label, res.IssuerLabel)
	if def.Template != "" {
		description += fmt.Sprintf(" from template %q", def.Template)
	}
	events.New(ctx, EventSource, pb.EventType_ProfileRegistered, "Profile registered").
		Org(orgID).
		Project(projectID).
		Reference(res.ID).
		Description("%s", description).
		Emit(s.orgs)
	return profilePb(ctx, res)
}

// GetProfile returns a profile of the org by ID, or by label resolved in
// the project then in the org
func (s *Service) GetProfile(ctx context.Context, req *privpb.GetProfileRequest) (*pb.CertProfile, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	orgID, err := s.scope.Org(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	var row *model.CertificateProfile
	switch {
	case req.ID != "":
		row, err = s.scope.Profile(ctx, orgID, xdb.ID(0), req.ID, pb.CA_GetProfile_FullMethodName)
	case req.Label != "":
		var projectID xdb.ID
		projectID, err = s.scope.Project(ctx, orgID, req.ProjectID)
		if err != nil {
			return nil, err
		}
		row, err = s.scope.ProfileByLabel(ctx, orgID, projectID, req.Label)
	default:
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "profile ID or label is required")
	}
	if err != nil {
		return nil, err
	}
	return profilePb(ctx, row)
}

// ListProfiles returns the profiles in scope, newest first; a project
// limits the result to its own profiles. Without a project, a member with
// project grants only lists the org-wide profiles and those of its
// projects. IDs and Labels narrow the list to the profiles of a page of
// certificates, at most maxListKeys each; a profile outside the scope is
// not returned.
func (s *Service) ListProfiles(ctx context.Context, req *privpb.ListProfilesRequest) (*pb.ProfilesResponse, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	orgID, err := s.scope.listOrg(ctx, req.OrgID, req.ProjectID)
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
	ids, err := parseIDs(ctx, req.IDs, "profile IDs")
	if err != nil {
		return nil, err
	}
	labels, err := listKeys(ctx, req.Labels, "labels")
	if err != nil {
		return nil, err
	}
	q := &query.ListProfilesRequest{
		AllOrgs:     orgID.IsZero(),
		OrgID:       orgID.UInt64(),
		ProjectID:   projectID.UInt64(),
		IssuerLabel: req.IssuerLabel,
		IDs:         ids,
		Labels:      labels,
		Limit:       query.Limit(req.Limit),
		Cursor:      cursor,
	}
	if projectID.IsZero() {
		q.ProjectIDs, err = s.scope.ListProjects(ctx, orgID)
		if err != nil {
			return nil, err
		}
	}
	res, err := s.db.ListProfiles(ctx, q)
	if err != nil {
		return nil, shared.CallError(ctx, err, "failed to list profiles")
	}
	list, err := res.Pb()
	if err != nil {
		return nil, shared.CallError(ctx, err, "invalid profile config")
	}
	return list, nil
}

// DeleteProfile deletes a profile of the org; a request that names a
// project deletes a profile of that project only. The delegated OCSP responder
// of an issuer is kept, unless a profile of the org takes the place of the one
// of the project.
func (s *Service) DeleteProfile(ctx context.Context, req *privpb.DeleteProfileRequest) (*emptypb.Empty, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	orgID, err := s.scope.Org(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	projectID, err := s.scope.RequestProject(ctx, orgID, req.ProjectID)
	if err != nil {
		return nil, err
	}
	row, err := s.scope.Profile(ctx, orgID, projectID, req.ID, pb.CA_DeleteProfile_FullMethodName)
	if err != nil {
		return nil, err
	}
	err = s.authorityTx(ctx, orgID, true, func(tx db.AuthorityTx) error {
		var next *model.CertificateProfile
		if !row.ProjectID.IsZero() {
			var err error
			next, err = resolvedProfile(ctx, tx, orgID, xdb.ID(0), row.Label)
			if err != nil {
				return shared.CallError(ctx, err, "unable to find profile")
			}
		}
		err := checkResponderIssuers(ctx, tx, orgID, row.ProjectID, row.Label, next)
		if err != nil {
			return err
		}
		deleted, err := tx.DeleteProfile(ctx, orgID.UInt64(), row.ID.UInt64())
		if err != nil {
			return shared.CallError(ctx, err, "failed to delete profile")
		}
		if deleted == 0 {
			return httperror.NewGrpcFromCtx(ctx, codes.NotFound, "profile not found")
		}
		return nil
	})
	if err != nil {
		return nil, err
	}
	s.invalidateProfile(row.OrgID, row.ProjectID, row.Label)
	logger.ContextKV(ctx, xlog.NOTICE,
		"status", "profile_deleted",
		"profile_id", row.ID.UnderscoreString(),
		"org_id", row.OrgID.UnderscoreString(),
		"project_id", row.ProjectID.UnderscoreString(),
		"profile", row.Label)
	events.New(ctx, EventSource, pb.EventType_ProfileDeleted, "Profile deleted").
		Org(orgID).
		Project(row.ProjectID).
		Reference(row.ID).
		Description("profile %q deleted", row.Label).
		Emit(s.orgs)
	return &emptypb.Empty{}, nil
}

// checkResponderIssuers refuses a change of the profile of a scope and label
// that takes the delegated OCSP responder of an issuer, which the CA then does
// not load: it signs no certificate and no CRL either. The label resolves to
// next after the change, nil for none. An issuer that does not load as it is
// refuses nothing. The rows are read in the transaction of the change, not from
// the registry, which an instance without a CA does not have.
func checkResponderIssuers(ctx context.Context, tx db.AuthorityTx, orgID, projectID xdb.ID, label string, next *model.CertificateProfile) error {
	current, err := resolvedProfile(ctx, tx, orgID, projectID, label)
	if err != nil {
		return shared.CallError(ctx, err, "unable to find profile")
	}
	if current == nil {
		// no issuer loads with it
		return nil
	}
	req := &query.ListResponderIssuersRequest{
		OrgID:     orgID.UInt64(),
		ProjectID: projectID.UInt64(),
		Profile:   label,
	}
	for {
		page, err := tx.ListResponderIssuers(ctx, req)
		if err != nil {
			return shared.CallError(ctx, err, "unable to find the issuers of the profile")
		}
		for _, issuer := range page.Rows {
			err = checkResponderIssuer(ctx, issuer, label, current, next)
			if err != nil {
				return err
			}
		}
		if !page.HasNextPage {
			return nil
		}
		req.Cursor, err = query.ParseCursor(page.Cursor)
		if err != nil {
			return shared.CallError(ctx, err, "unable to find the issuers of the profile")
		}
	}
}

// checkResponderIssuer refuses the change of the responder profile of the
// issuer from current to next when the CA loads the issuer before it and not
// after it
func checkResponderIssuer(ctx context.Context, issuer *model.ResponderIssuer, label string, current, next *model.CertificateProfile) error {
	cfg, err := issuer.GetConfig()
	if err != nil {
		// settings that do not parse are not loaded
		return nil
	}
	refusal := core.CheckResponderProfile(issuer.Label, cfg, next)
	if refusal == nil || core.CheckResponderProfile(issuer.Label, cfg, current) != nil {
		return nil
	}
	if !errors.Is(refusal, core.ErrInvalidIssuerRequest) {
		return shared.CallError(ctx, refusal, "unable to check the issuers of the profile")
	}
	return preconditionFailed(ctx, "profile %q is the delegated OCSP responder of issuer %s (%s), which would sign nothing: %s",
		label, issuer.Label, issuer.ID.String(), refusal.Error())
}

// profileFinder reads the profile of an exact scope and label: the DB, or the
// transaction of an operation
type profileFinder interface {
	FindProfile(ctx context.Context, orgID, projectID uint64, label string) (*model.CertificateProfile, error)
}

// resolvedProfile returns the profile the label resolves to in the project,
// then in the org, or nil when there is none
func resolvedProfile(ctx context.Context, store profileFinder, orgID, projectID xdb.ID, label string) (*model.CertificateProfile, error) {
	row, err := store.FindProfile(ctx, orgID.UInt64(), projectID.UInt64(), label)
	if err != nil && xdb.IsNotFoundError(err) && !projectID.IsZero() {
		row, err = store.FindProfile(ctx, orgID.UInt64(), 0, label)
	}
	if err != nil {
		if xdb.IsNotFoundError(err) {
			return nil, nil
		}
		return nil, err
	}
	return row, nil
}

// invalidateProfile drops the cached resolutions of the profile in the
// issuer registry of this instance, after the change is committed, and has
// the issuers in memory that were built with the profile as their delegated
// OCSP responder built again: they keep the profile for as long as they are
// in memory (core.Registry.InvalidateProfile). The registry knows which
// issuers these are, and which rows it has in memory under a label name the
// profile as the responder, so the service reads no issuer for it. Another
// backend instance sees the change after ca.issuer_cache_ttl (DESIGN.md
// section 5.1)
func (s *Service) invalidateProfile(orgID, projectID xdb.ID, label string) {
	if s.registry != nil {
		s.registry.InvalidateProfile(orgID, projectID, label)
	}
}

// profilePb converts a profile row to its API message
func profilePb(ctx context.Context, row *model.CertificateProfile) (*pb.CertProfile, error) {
	res, err := row.Pb()
	if err != nil {
		return nil, shared.CallError(ctx, err, "invalid profile config")
	}
	return res, nil
}
