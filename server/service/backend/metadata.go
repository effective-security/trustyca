package backend

import (
	"context"

	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/privpb"
	"google.golang.org/grpc/codes"
)

// GetServerMetadata returns what the deployment tells the people who set up
// an issuer: the public addresses of `ca.issuer_urls`, each with the URL
// templates the settings of an issuer may name and the one to offer first,
// and whether an org can register key providers of its own, with an AWS role
// or without (`ca.org_key_providers`). It answers the configuration of this
// instance, which is the one that enforces it, and nothing of the request or
// of a listener; the answer is the same for every org, an address the
// operator did not configure is returned as Unconfigured, and an instance
// that takes no key providers of orgs says so.
func (s *Service) GetServerMetadata(ctx context.Context, req *privpb.GetServerMetadataRequest) (*pb.ServerMetadata, error) {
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
	return &pb.ServerMetadata{
		IssuerURLs:      s.registry.IssuerURLs().Pb(),
		OrgKeyProviders: s.registry.Keys().OrgProviders().Metadata(),
	}, nil
}

// checkIssuerURLs refuses the settings of an issuer that name an address
// the deployment does not allow (`ca.issuer_urls`): the check of a
// registration, an import and an update, direct or of a ceremony, which
// runs it again when it is executed. The settings of an update may keep the
// address the issuer has (current).
func (s *Service) checkIssuerURLs(ctx context.Context, cfg, current *pb.IssuerConfig) error {
	err := s.registry.IssuerURLs().Check(cfg, current)
	if err != nil {
		return httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid config: %s", err.Error())
	}
	return nil
}

// setUnlistedURLs reports the addresses of the issuers that the deployment
// does not list: those of an issuer registered before the list, which keeps
// signing with them. It returns false without a CA: the list is that of the
// instance that signs, and the addresses are not checked. The addresses that
// a new issuer with the label does not take are reported with them: they are
// a rule of the settings and need no list (pbconv.UninheritedURLs), and so
// is a key that the service does not generate (pbconv.SetKeySpecUnsupported).
func (s *Service) setUnlistedURLs(issuers ...*pb.Issuer) bool {
	pbconv.SetUninheritedURLs(issuers...)
	pbconv.SetKeySpecUnsupported(issuers...)
	if s.registry == nil {
		return false
	}
	pbconv.SetUnlistedURLs(s.registry.IssuerURLs().Pb(), issuers...)
	return true
}
