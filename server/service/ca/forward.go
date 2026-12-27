package ca

import (
	"context"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/service/shared"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
	"google.golang.org/protobuf/types/known/emptypb"
)

// orgIDField is the field of a privpb request that names the org
const orgIDField = "OrgID"

// privpbPackage is the package of the Backend requests, whose OrgID the
// forwarder sets
const privpbPackage protoreflect.FullName = "privpb"

// RegisterIssuer creates an issuer of the org (Backend.RegisterIssuer)
func (s *Service) RegisterIssuer(ctx context.Context, req *pb.RegisterIssuerRequest) (*pb.Issuer, error) {
	return forward(ctx, s, req, privpb.BackendServer.RegisterIssuer)
}

// ImportIssuer registers an existing issuer and its key
// (Backend.ImportIssuer)
func (s *Service) ImportIssuer(ctx context.Context, req *pb.ImportIssuerRequest) (*pb.Issuer, error) {
	return forward(ctx, s, req, privpb.BackendServer.ImportIssuer)
}

// ActivateIssuer activates a Pending issuer (Backend.ActivateIssuer)
func (s *Service) ActivateIssuer(ctx context.Context, req *pb.ActivateIssuerRequest) (*pb.Issuer, error) {
	return forward(ctx, s, req, privpb.BackendServer.ActivateIssuer)
}

// UpdateIssuer changes the settings or the status of an issuer
// (Backend.UpdateIssuer)
func (s *Service) UpdateIssuer(ctx context.Context, req *pb.UpdateIssuerRequest) (*pb.Issuer, error) {
	return forward(ctx, s, req, privpb.BackendServer.UpdateIssuer)
}

// SignIssuerCertificate signs the certificate of a subordinate CA whose key
// is outside the scope with a CA profile of an issuer of the org
func (s *Service) SignIssuerCertificate(ctx context.Context, req *pb.SignIssuerCertificateRequest) (*pb.IssuerCertificateResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.SignIssuerCertificate)
}

// DeleteIssuer removes a Pending issuer and destroys its key
func (s *Service) DeleteIssuer(ctx context.Context, req *pb.DeleteIssuerRequest) (*emptypb.Empty, error) {
	return forward(ctx, s, req, privpb.BackendServer.DeleteIssuer)
}

// GetKeyProviders returns the key providers the org can use
// (Backend.GetKeyProviders)
func (s *Service) GetKeyProviders(ctx context.Context, req *pb.GetKeyProvidersRequest) (*pb.KeyProvidersResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.GetKeyProviders)
}

// RegisterKeyProvider registers a key provider of the org
// (Backend.RegisterKeyProvider)
func (s *Service) RegisterKeyProvider(ctx context.Context, req *pb.RegisterKeyProviderRequest) (*pb.OrgKeyProvider, error) {
	return forward(ctx, s, req, privpb.BackendServer.RegisterKeyProvider)
}

// VerifyKeyProvider checks the credentials of a key provider of the org and
// makes it Active
// (Backend.VerifyKeyProvider)
func (s *Service) VerifyKeyProvider(ctx context.Context, req *pb.VerifyKeyProviderRequest) (*pb.OrgKeyProvider, error) {
	return forward(ctx, s, req, privpb.BackendServer.VerifyKeyProvider)
}

// UpdateKeyProvider replaces the credentials of a key provider of the org
// (Backend.UpdateKeyProvider)
func (s *Service) UpdateKeyProvider(ctx context.Context, req *pb.UpdateKeyProviderRequest) (*pb.OrgKeyProvider, error) {
	return forward(ctx, s, req, privpb.BackendServer.UpdateKeyProvider)
}

// DeleteKeyProvider removes a key provider of the org that no issuer uses
// (Backend.DeleteKeyProvider)
func (s *Service) DeleteKeyProvider(ctx context.Context, req *pb.DeleteKeyProviderRequest) (*emptypb.Empty, error) {
	return forward(ctx, s, req, privpb.BackendServer.DeleteKeyProvider)
}

// GetOrgKeyProviders returns every key provider of the org
// (Backend.GetOrgKeyProviders)
func (s *Service) GetOrgKeyProviders(ctx context.Context, req *pb.GetOrgKeyProvidersRequest) (*pb.OrgKeyProvidersResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.GetOrgKeyProviders)
}

// GetServerMetadata returns the public addresses the server configures for
// the issuers (Backend.GetServerMetadata)
func (s *Service) GetServerMetadata(ctx context.Context, req *pb.GetServerMetadataRequest) (*pb.ServerMetadata, error) {
	return forward(ctx, s, req, privpb.BackendServer.GetServerMetadata)
}

// GetIssuer returns an issuer of the org (Backend.GetIssuer)
func (s *Service) GetIssuer(ctx context.Context, req *pb.GetIssuerRequest) (*pb.Issuer, error) {
	return forward(ctx, s, req, privpb.BackendServer.GetIssuer)
}

// ListIssuers returns the issuers of the org (Backend.ListIssuers)
func (s *Service) ListIssuers(ctx context.Context, req *pb.ListIssuersRequest) (*pb.IssuersResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.ListIssuers)
}

// RegisterRoot registers a trust anchor of the org (Backend.RegisterRoot)
func (s *Service) RegisterRoot(ctx context.Context, req *pb.RegisterRootRequest) (*pb.RootCertificate, error) {
	return forward(ctx, s, req, privpb.BackendServer.RegisterRoot)
}

// ListRoots returns the trust anchors of the org (Backend.ListRoots)
func (s *Service) ListRoots(ctx context.Context, req *pb.ListRootsRequest) (*pb.RootsResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.ListRoots)
}

// RegisterProfile creates or replaces a profile (Backend.RegisterProfile)
func (s *Service) RegisterProfile(ctx context.Context, req *pb.RegisterProfileRequest) (*pb.CertProfile, error) {
	return forward(ctx, s, req, privpb.BackendServer.RegisterProfile)
}

// GetProfileTemplates returns the profile catalog of the server
// (Backend.GetProfileTemplates)
func (s *Service) GetProfileTemplates(ctx context.Context, req *pb.GetProfileTemplatesRequest) (*pb.ProfileTemplatesResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.GetProfileTemplates)
}

// GetProfile returns a profile of the org (Backend.GetProfile)
func (s *Service) GetProfile(ctx context.Context, req *pb.GetProfileRequest) (*pb.CertProfile, error) {
	return forward(ctx, s, req, privpb.BackendServer.GetProfile)
}

// ListProfiles returns the profiles of the org (Backend.ListProfiles)
func (s *Service) ListProfiles(ctx context.Context, req *pb.ListProfilesRequest) (*pb.ProfilesResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.ListProfiles)
}

// DeleteProfile deletes a profile of the org (Backend.DeleteProfile)
func (s *Service) DeleteProfile(ctx context.Context, req *pb.DeleteProfileRequest) (*emptypb.Empty, error) {
	return forward(ctx, s, req, privpb.BackendServer.DeleteProfile)
}

// SignCertificate signs a certificate (Backend.SignCertificate)
func (s *Service) SignCertificate(ctx context.Context, req *pb.SignCertificateRequest) (*pb.CertificateResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.SignCertificate)
}

// GetCertificate returns a certificate of the org (Backend.GetCertificate)
func (s *Service) GetCertificate(ctx context.Context, req *pb.GetCertificateRequest) (*pb.CertificateResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.GetCertificate)
}

// ListCertificates returns the certificates of the org
// (Backend.ListCertificates)
func (s *Service) ListCertificates(ctx context.Context, req *pb.ListCertificatesRequest) (*pb.CertificatesResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.ListCertificates)
}

// UpdateCertificateLabel updates the label and metadata of a certificate
// (Backend.UpdateCertificateLabel)
func (s *Service) UpdateCertificateLabel(ctx context.Context, req *pb.UpdateCertificateLabelRequest) (*pb.CertificateResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.UpdateCertificateLabel)
}

// RevokeCertificate revokes a certificate of the org
// (Backend.RevokeCertificate)
func (s *Service) RevokeCertificate(ctx context.Context, req *pb.RevokeCertificateRequest) (*pb.RevokedCertificateResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.RevokeCertificate)
}

// ListRevokedCertificates returns the revoked certificates of the org
// (Backend.ListRevokedCertificates)
func (s *Service) ListRevokedCertificates(ctx context.Context, req *pb.ListRevokedCertificatesRequest) (*pb.RevokedCertificatesResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.ListRevokedCertificates)
}

// GetCRL returns the current CRL of an issuer of the org (Backend.GetCRL)
func (s *Service) GetCRL(ctx context.Context, req *pb.GetCrlRequest) (*pb.CrlResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.GetCRL)
}

// PublishCrls publishes CRLs (Backend.PublishCrls)
func (s *Service) PublishCrls(ctx context.Context, req *pb.PublishCrlsRequest) (*pb.CrlsResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.PublishCrls)
}

// ImportCrl stores the CRL of an upstream CA of the org (Backend.ImportCrl)
func (s *Service) ImportCrl(ctx context.Context, req *pb.ImportCrlRequest) (*pb.CrlResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.ImportCrl)
}

// SignOCSP signs an OCSP response (Backend.SignOCSP); the request names the
// issuer by its key hash and carries no tenant, so it is sent as is
func (s *Service) SignOCSP(ctx context.Context, req *pb.OCSPRequest) (*pb.OCSPResponse, error) {
	return shared.Forward(ctx, s.backend, req, privpb.BackendServer.SignOCSP)
}

// GetSummary returns the counts of the org's dashboard (Backend.GetSummary)
func (s *Service) GetSummary(ctx context.Context, req *pb.GetSummaryRequest) (*pb.SummaryResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.GetSummary)
}

// GetPolicy returns the approval policy that applies to a scope
// (Backend.GetPolicy)
func (s *Service) GetPolicy(ctx context.Context, req *pb.GetPolicyRequest) (*pb.ApprovalPolicy, error) {
	return forward(ctx, s, req, privpb.BackendServer.GetPolicy)
}

// SetPolicy sets the approval policy of the org or of a project
// (Backend.SetPolicy)
func (s *Service) SetPolicy(ctx context.Context, req *pb.SetPolicyRequest) (*pb.ApprovalPolicy, error) {
	return forward(ctx, s, req, privpb.BackendServer.SetPolicy)
}

// CreateCeremony freezes an operation and asks for its approvals
// (Backend.CreateCeremony). The operation of the request is converted with
// it, and names the org of the token too: the backend takes the org of
// every operation from the request, but a remote backend validates the
// operation, whose OrgID is required.
func (s *Service) CreateCeremony(ctx context.Context, req *pb.CreateCeremonyRequest) (*pb.Ceremony, error) {
	return forward(ctx, s, req, privpb.BackendServer.CreateCeremony)
}

// ApproveCeremony records the approval of the caller
// (Backend.ApproveCeremony)
func (s *Service) ApproveCeremony(ctx context.Context, req *pb.ApproveCeremonyRequest) (*pb.Ceremony, error) {
	return forward(ctx, s, req, privpb.BackendServer.ApproveCeremony)
}

// RejectCeremony records the refusal of the caller (Backend.RejectCeremony)
func (s *Service) RejectCeremony(ctx context.Context, req *pb.RejectCeremonyRequest) (*pb.Ceremony, error) {
	return forward(ctx, s, req, privpb.BackendServer.RejectCeremony)
}

// CancelCeremony withdraws a ceremony (Backend.CancelCeremony)
func (s *Service) CancelCeremony(ctx context.Context, req *pb.CancelCeremonyRequest) (*pb.Ceremony, error) {
	return forward(ctx, s, req, privpb.BackendServer.CancelCeremony)
}

// ExecuteCeremony runs the frozen request of an Approved ceremony
// (Backend.ExecuteCeremony)
func (s *Service) ExecuteCeremony(ctx context.Context, req *pb.ExecuteCeremonyRequest) (*pb.ExecuteCeremonyResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.ExecuteCeremony)
}

// GetCeremony returns a ceremony with its record (Backend.GetCeremony)
func (s *Service) GetCeremony(ctx context.Context, req *pb.GetCeremonyRequest) (*pb.Ceremony, error) {
	return forward(ctx, s, req, privpb.BackendServer.GetCeremony)
}

// ListCeremonies returns the ceremonies of the org (Backend.ListCeremonies)
func (s *Service) ListCeremonies(ctx context.Context, req *pb.ListCeremoniesRequest) (*pb.CeremoniesResponse, error) {
	return forward(ctx, s, req, privpb.BackendServer.ListCeremonies)
}

// forward calls the method of the backend with the privpb counterpart of
// the public request and the context of the caller: the backend runs the
// method as that caller. The counterpart has the fields of the public
// request under the same numbers, so it is decoded from the encoding of
// the public request, and its OrgID, as that of a privpb request it
// carries (the operation of a ceremony), is always the org of the caller's
// token, never a value the caller encoded in field 1. A nil request stays
// nil. A backend that cannot be reached is Unavailable, and the next call
// tries again.
func forward[Req proto.Message, PReq interface {
	*T
	proto.Message
}, T any, Res any](ctx context.Context, s *Service, req Req, method func(privpb.BackendServer, context.Context, PReq) (Res, error)) (Res, error) {
	var zero Res
	var preq PReq
	var err error
	if req.ProtoReflect().IsValid() {
		preq, err = counterpart[PReq](req, authctx.FromContext(ctx).OrgID().String())
		if err != nil {
			// the encoding is the one of the request
			return zero, httperror.InvalidRequest("unable to forward the request").WithCause(err).WithContext(ctx)
		}
	}
	return shared.Forward(ctx, s.backend, preq, method)
}

// counterpart returns the privpb request with the fields of the public
// request and the org
func counterpart[PReq interface {
	*T
	proto.Message
}, T any](req proto.Message, orgID string) (PReq, error) {
	data, err := proto.Marshal(req)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to encode the request")
	}
	preq := PReq(new(T))
	err = proto.Unmarshal(data, preq)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to decode the request")
	}
	m := preq.ProtoReflect()
	fd := m.Descriptor().Fields().ByName(orgIDField)
	if fd == nil {
		return nil, errors.Errorf("%s has no %s", m.Descriptor().FullName(), orgIDField)
	}
	m.Set(fd, protoreflect.ValueOfString(orgID))
	m.SetUnknown(nil)
	setNestedOrg(m, orgID)
	return preq, nil
}

// setNestedOrg sets the org on the privpb requests that the request carries
// in its singular message fields, and drops their unknown fields
func setNestedOrg(m protoreflect.Message, orgID string) {
	var nested []protoreflect.Message
	m.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
		if fd.Kind() == protoreflect.MessageKind && fd.Cardinality() != protoreflect.Repeated &&
			fd.Message().ParentFile().Package() == privpbPackage {
			nested = append(nested, v.Message())
		}
		return true
	})
	for _, op := range nested {
		if fd := op.Descriptor().Fields().ByName(orgIDField); fd != nil {
			op.Set(fd, protoreflect.ValueOfString(orgID))
		}
		op.SetUnknown(nil)
	}
}
