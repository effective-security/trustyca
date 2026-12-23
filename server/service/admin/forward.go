package admin

import (
	"context"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/service/shared"
	"google.golang.org/protobuf/types/known/emptypb"
)

// RegisterIssuer creates an issuer of the org (Backend.RegisterIssuer)
func (s *Service) RegisterIssuer(ctx context.Context, req *privpb.RegisterIssuerRequest) (*pb.Issuer, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.RegisterIssuer)
}

// ImportIssuer registers an existing issuer and its key
// (Backend.ImportIssuer)
func (s *Service) ImportIssuer(ctx context.Context, req *privpb.ImportIssuerRequest) (*pb.Issuer, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.ImportIssuer)
}

// ActivateIssuer activates a Pending issuer (Backend.ActivateIssuer)
func (s *Service) ActivateIssuer(ctx context.Context, req *privpb.ActivateIssuerRequest) (*pb.Issuer, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.ActivateIssuer)
}

// UpdateIssuer changes the settings or the status of an issuer
// (Backend.UpdateIssuer)
func (s *Service) UpdateIssuer(ctx context.Context, req *privpb.UpdateIssuerRequest) (*pb.Issuer, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.UpdateIssuer)
}

// SignIssuerCertificate signs the certificate of a subordinate CA whose key
// is outside the scope with a CA profile of an issuer of the org
func (s *Service) SignIssuerCertificate(ctx context.Context, req *privpb.SignIssuerCertificateRequest) (*pb.IssuerCertificateResponse, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.SignIssuerCertificate)
}

// DeleteIssuer removes a Pending issuer and destroys its key
func (s *Service) DeleteIssuer(ctx context.Context, req *privpb.DeleteIssuerRequest) (*emptypb.Empty, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.DeleteIssuer)
}

// GetKeyProviders lists available providers. Admin may omit OrgID for all orgs.
func (s *Service) GetKeyProviders(ctx context.Context, req *privpb.GetKeyProvidersRequest) (*pb.KeyProvidersResponse, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.GetKeyProviders)
}

// RegisterKeyProvider registers a key provider of the org
// (Backend.RegisterKeyProvider)
func (s *Service) RegisterKeyProvider(ctx context.Context, req *privpb.RegisterKeyProviderRequest) (*pb.OrgKeyProvider, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.RegisterKeyProvider)
}

// VerifyKeyProvider checks the credentials of a key provider of the org and
// makes it Active
// (Backend.VerifyKeyProvider)
func (s *Service) VerifyKeyProvider(ctx context.Context, req *privpb.VerifyKeyProviderRequest) (*pb.OrgKeyProvider, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.VerifyKeyProvider)
}

// UpdateKeyProvider replaces the credentials of a key provider of the org
// (Backend.UpdateKeyProvider)
func (s *Service) UpdateKeyProvider(ctx context.Context, req *privpb.UpdateKeyProviderRequest) (*pb.OrgKeyProvider, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.UpdateKeyProvider)
}

// DeleteKeyProvider removes a key provider of the org that no issuer uses
// (Backend.DeleteKeyProvider)
func (s *Service) DeleteKeyProvider(ctx context.Context, req *privpb.DeleteKeyProviderRequest) (*emptypb.Empty, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.DeleteKeyProvider)
}

// GetOrgKeyProviders returns every key provider of the org
// (Backend.GetOrgKeyProviders)
func (s *Service) GetOrgKeyProviders(ctx context.Context, req *privpb.GetOrgKeyProvidersRequest) (*pb.OrgKeyProvidersResponse, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.GetOrgKeyProviders)
}

// GetServerMetadata returns the configured public addresses of the
// issuers. Admin may omit OrgID.
func (s *Service) GetServerMetadata(ctx context.Context, req *privpb.GetServerMetadataRequest) (*pb.ServerMetadata, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.GetServerMetadata)
}

// GetIssuer returns an issuer of the org (Backend.GetIssuer)
func (s *Service) GetIssuer(ctx context.Context, req *privpb.GetIssuerRequest) (*pb.Issuer, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.GetIssuer)
}

// RegisterRoot registers a trust anchor of the org (Backend.RegisterRoot)
func (s *Service) RegisterRoot(ctx context.Context, req *privpb.RegisterRootRequest) (*pb.RootCertificate, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.RegisterRoot)
}

// ListRoots lists trust anchors in scope. Admin may omit OrgID to list all orgs.
func (s *Service) ListRoots(ctx context.Context, req *privpb.ListRootsRequest) (*pb.RootsResponse, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.ListRoots)
}

// RegisterProfile creates or replaces a profile (Backend.RegisterProfile)
func (s *Service) RegisterProfile(ctx context.Context, req *privpb.RegisterProfileRequest) (*pb.CertProfile, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.RegisterProfile)
}

// GetProfileTemplates returns the shared catalog. Admin may omit OrgID.
func (s *Service) GetProfileTemplates(ctx context.Context, req *privpb.GetProfileTemplatesRequest) (*pb.ProfileTemplatesResponse, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.GetProfileTemplates)
}

// GetProfile returns a profile of the org (Backend.GetProfile)
func (s *Service) GetProfile(ctx context.Context, req *privpb.GetProfileRequest) (*pb.CertProfile, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.GetProfile)
}

// ListProfiles lists profiles in scope. Admin may omit OrgID to list all orgs.
func (s *Service) ListProfiles(ctx context.Context, req *privpb.ListProfilesRequest) (*pb.ProfilesResponse, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.ListProfiles)
}

// DeleteProfile deletes a profile of the org (Backend.DeleteProfile)
func (s *Service) DeleteProfile(ctx context.Context, req *privpb.DeleteProfileRequest) (*emptypb.Empty, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.DeleteProfile)
}

// GetCertificate returns a certificate of the org (Backend.GetCertificate)
func (s *Service) GetCertificate(ctx context.Context, req *privpb.GetCertificateRequest) (*pb.CertificateResponse, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.GetCertificate)
}

// RevokeCertificate revokes a certificate of the org
// (Backend.RevokeCertificate)
func (s *Service) RevokeCertificate(ctx context.Context, req *privpb.RevokeCertificateRequest) (*pb.RevokedCertificateResponse, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.RevokeCertificate)
}

// GetCRL returns the current CRL of an issuer of the org (Backend.GetCRL)
func (s *Service) GetCRL(ctx context.Context, req *privpb.GetCrlRequest) (*pb.CrlResponse, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.GetCRL)
}

// PublishCrls publishes CRLs (Backend.PublishCrls)
func (s *Service) PublishCrls(ctx context.Context, req *privpb.PublishCrlsRequest) (*pb.CrlsResponse, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.PublishCrls)
}

// ImportCrl stores the CRL of an upstream CA of the org (Backend.ImportCrl)
func (s *Service) ImportCrl(ctx context.Context, req *privpb.ImportCrlRequest) (*pb.CrlResponse, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.ImportCrl)
}

// GetSummary returns the counts of the org's dashboard (Backend.GetSummary)
func (s *Service) GetSummary(ctx context.Context, req *privpb.GetSummaryRequest) (*pb.SummaryResponse, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.GetSummary)
}

// GetPolicy returns the approval policy that applies to a scope
// (Backend.GetPolicy)
func (s *Service) GetPolicy(ctx context.Context, req *privpb.GetPolicyRequest) (*pb.ApprovalPolicy, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.GetPolicy)
}

// SetPolicy sets the approval policy of the org or of a project
// (Backend.SetPolicy)
func (s *Service) SetPolicy(ctx context.Context, req *privpb.SetPolicyRequest) (*pb.ApprovalPolicy, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.SetPolicy)
}

// CreateCeremony freezes an operation and asks for its approvals
// (Backend.CreateCeremony). The operation of the request is converted with
// it: the backend takes the org of every operation from the request, never
// from the operation.
func (s *Service) CreateCeremony(ctx context.Context, req *privpb.CreateCeremonyRequest) (*pb.Ceremony, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.CreateCeremony)
}

// ApproveCeremony records the approval of the caller
// (Backend.ApproveCeremony)
func (s *Service) ApproveCeremony(ctx context.Context, req *privpb.ApproveCeremonyRequest) (*pb.Ceremony, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.ApproveCeremony)
}

// RejectCeremony records the refusal of the caller (Backend.RejectCeremony)
func (s *Service) RejectCeremony(ctx context.Context, req *privpb.RejectCeremonyRequest) (*pb.Ceremony, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.RejectCeremony)
}

// CancelCeremony withdraws a ceremony (Backend.CancelCeremony)
func (s *Service) CancelCeremony(ctx context.Context, req *privpb.CancelCeremonyRequest) (*pb.Ceremony, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.CancelCeremony)
}

// ExecuteCeremony runs the frozen request of an Approved ceremony
// (Backend.ExecuteCeremony)
func (s *Service) ExecuteCeremony(ctx context.Context, req *privpb.ExecuteCeremonyRequest) (*pb.ExecuteCeremonyResponse, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.ExecuteCeremony)
}

// GetCeremony returns a ceremony with its record (Backend.GetCeremony)
func (s *Service) GetCeremony(ctx context.Context, req *privpb.GetCeremonyRequest) (*pb.Ceremony, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.GetCeremony)
}

// ListCeremonies lists ceremonies in scope. Admin may omit OrgID to list all orgs.
func (s *Service) ListCeremonies(ctx context.Context, req *privpb.ListCeremoniesRequest) (*pb.CeremoniesResponse, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.ListCeremonies)
}
