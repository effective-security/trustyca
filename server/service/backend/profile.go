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
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/events"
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
		return nil, httperror.WrapWithCtx(ctx, err, "unable to copy profile template")
	}
	return def, nil
}

// RegisterProfile creates a profile of the org or of the project, or
// replaces the one with the same label in the same scope. The profile is
// the definition of the request, or the copy of a template of the profile
// catalog with the fields the request sets; the copy is a row of the org,
// which a later change of the catalog does not touch. The profile is
// validated as the authority will sign with it; its issuer label binds it
// to an issuer of the org, or to any issuer that allows it.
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
	if err != nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "%s", err.Error())
	}
	res, err := s.db.RegisterProfile(ctx, m)
	if err != nil {
		return nil, httperror.WrapWithCtx(ctx, err, "failed to register profile")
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
		return nil, httperror.WrapWithCtx(ctx, err, "failed to list profiles")
	}
	list, err := res.Pb()
	if err != nil {
		return nil, httperror.WrapWithCtx(ctx, err, "invalid profile config")
	}
	return list, nil
}

// DeleteProfile deletes a profile of the org; a request that names a
// project deletes a profile of that project only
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
	deleted, err := s.db.DeleteProfile(ctx, orgID.UInt64(), row.ID.UInt64())
	if err != nil {
		return nil, httperror.WrapWithCtx(ctx, err, "failed to delete profile")
	}
	if deleted == 0 {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "profile not found")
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

// invalidateProfile drops the cached resolutions of the profile in the
// issuer registry of this instance; another backend instance sees the
// change after ca.issuer_cache_ttl (DESIGN.md section 5.1)
func (s *Service) invalidateProfile(orgID, projectID xdb.ID, label string) {
	if s.registry != nil {
		s.registry.InvalidateProfile(orgID, projectID, label)
	}
}

// profilePb converts a profile row to its API message
func profilePb(ctx context.Context, row *model.CertificateProfile) (*pb.CertProfile, error) {
	res, err := row.Pb()
	if err != nil {
		return nil, httperror.WrapWithCtx(ctx, err, "invalid profile config")
	}
	return res, nil
}
