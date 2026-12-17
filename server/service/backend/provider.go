package backend

import (
	"context"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xlog"
	"google.golang.org/grpc/codes"
)

// GetKeyProviders returns the key providers the org can keep the keys of
// its issuers in, in the order of preference of the configuration
// (ca.key_providers): the first one that takes an authority type is the
// provider of a RegisterIssuer that names none. A provider that does not
// admit the org is not returned, and nothing of the configuration of a
// provider is: its name, description, kind and types only.
func (s *Service) GetKeyProviders(ctx context.Context, req *privpb.GetKeyProvidersRequest) (*pb.KeyProvidersResponse, error) {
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
	_, err = s.scope.Project(ctx, orgID, req.ProjectID)
	if err != nil {
		return nil, err
	}
	providers := s.registry.Keys().Providers(orgID, req.Type)
	res := &pb.KeyProvidersResponse{
		Providers: make([]*pb.KeyProvider, 0, len(providers)),
	}
	for _, p := range providers {
		res.Providers = append(res.Providers, p.Pb())
	}
	return res, nil
}

// keyProviderError maps a failure to select the key provider of an issuer:
// a provider that does not exist, or that the org or the authority type may
// not use, is the client's and is not told apart
func (s *Service) keyProviderError(ctx context.Context, err error, name string, typ pb.AuthorityType_Enum) error {
	switch {
	case errors.Is(err, core.ErrSoftwareKeysDisabled):
		return httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid key provider: %s", err.Error())
	case errors.Is(err, core.ErrKeyProviderNotFound):
		if name == "" {
			return httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "no key provider for an authority of type %s", typ.String())
		}
		return httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid key provider: %s", name)
	}
	logger.ContextKV(ctx, xlog.ERROR,
		"reason", "key_provider",
		"err", err.Error())
	return httperror.WrapWithCtx(ctx, err, "unable to select key provider")
}
