package backend

import (
	"context"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xlog"
	"google.golang.org/grpc/codes"
)

// GetKeyProviders lists enabled providers in preference order: the Active ones
// of the org, then those of the deployment. An operator may omit the org to
// see all providers of the deployment for the selected authority type.
// The response exposes only names, descriptions, kinds and types, and the ID
// of a provider of the org.
func (s *Service) GetKeyProviders(ctx context.Context, req *privpb.GetKeyProvidersRequest) (*pb.KeyProvidersResponse, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	err := s.requireCA(ctx)
	if err != nil {
		return nil, err
	}
	orgID, err := s.scope.listOrg(ctx, req.OrgID, req.ProjectID)
	if err != nil {
		return nil, err
	}
	_, err = s.scope.Project(ctx, orgID, req.ProjectID)
	if err != nil {
		return nil, err
	}
	keys := s.registry.Keys()
	var providers []*core.KeyProvider
	if orgID.IsZero() {
		providers = keys.AvailableProviders(req.Type)
	} else {
		providers, err = keys.Providers(ctx, orgID, req.Type)
		if err != nil {
			return nil, shared.ServerError(ctx, err, "unable to read the key providers")
		}
	}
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
// not use, is the client's and is not told apart. One that does not load is
// Internal, whatever its error says.
func (s *Service) keyProviderError(ctx context.Context, err error, name string, typ pb.AuthorityType_Enum) error {
	switch {
	case errors.Is(err, core.ErrSoftwareKeysDisabled):
		return httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid key provider: %s", err.Error())
	case errors.Is(err, core.ErrKeyProviderNotActive):
		return preconditionFailed(ctx, "the key provider is not verified: %s", name)
	case errors.Is(err, core.ErrKeyProviderOpen):
		return preconditionFailed(ctx, "%s: require it in the trust policy of the role, then verify the key provider", err.Error())
	case errors.Is(err, core.ErrKeyProviderDenied):
		return preconditionFailed(ctx, "%s: check the role and its trust policy, then verify the key provider", err.Error())
	case errors.Is(err, core.ErrKeyProviderRoleOff):
		return preconditionFailed(ctx, "%s: update the key provider with an access key", err.Error())
	case errors.Is(err, core.ErrKeyProviderNotFound):
		if name == "" {
			return httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "no key provider for an authority of type %s", typ.String())
		}
		return httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid key provider: %s", name)
	}
	logger.ContextKV(ctx, xlog.ERROR,
		"reason", "key_provider",
		"err", err.Error())
	return httperror.NewGrpcFromCtx(ctx, codes.Internal, "unable to select key provider")
}
