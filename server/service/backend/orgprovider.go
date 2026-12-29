package backend

import (
	"context"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/emptypb"
)

const (
	keyProviderChangedMsg  = "the key provider changed: try again"
	keyProviderNotFoundMsg = "key provider not found"

	// verifyAttempts bounds the verifications of one request, when scheduled
	// checks of the role store their results in the meantime
	verifyAttempts = 3
)

// RegisterKeyProvider registers a key provider of the org: its own account of
// a cloud key management service (Documentation/design/authorities.md section
// 6.3). It is Pending until VerifyKeyProvider, and nothing is asked of the
// cloud. The methods on the key providers of an org are not under its approval
// policy: they make no key and sign nothing.
func (s *Service) RegisterKeyProvider(ctx context.Context, req *privpb.RegisterKeyProviderRequest) (*pb.OrgKeyProvider, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	orgID, err := s.keyProviderOrg(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	keys := s.registry.Keys()
	providers := keys.OrgProviders()
	err = providers.CheckEnabled()
	if err != nil {
		return nil, s.orgProviderError(ctx, err)
	}
	name := strings.TrimSpace(req.Name)
	if name == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing name")
	}
	if keys.ReservedName(name, orgID) {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists, "key provider name is already used: %s", name)
	}
	row, err := providers.NewRow(ctx, &core.NewOrgKeyProviderRequest{
		ID:             s.db.NextID(),
		OrgID:          orgID,
		Name:           name,
		Description:    req.Description,
		Cloud:          req.Cloud,
		Region:         req.Region,
		KeyRing:        req.KeyRing,
		AuthorityTypes: req.AuthorityTypes,
		Credentials:    req.Credentials,
	})
	if err != nil {
		return nil, s.orgProviderError(ctx, err)
	}
	row, err = s.db.RegisterKeyProvider(ctx, row)
	if err != nil {
		switch {
		case db.IsUniqueViolation(err, db.UniqueKeyProviderName):
			return nil, httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists, "key provider name is already used: %s", name)
		case errors.Is(err, db.ErrTooManyKeyProviders):
			return nil, preconditionFailed(ctx, "an org has at most %d key providers", model.MaxKeyProviders)
		}
		return nil, shared.CallError(ctx, err, "failed to register key provider")
	}
	s.keyProviderEvent(ctx, pb.EventType_KeyProviderRegistered, "Key provider registered", row)
	return s.orgProviderPb(ctx, row)
}

// VerifyKeyProvider checks the credentials of a key provider of the org
// against its cloud account and makes the provider Active
func (s *Service) VerifyKeyProvider(ctx context.Context, req *privpb.VerifyKeyProviderRequest) (*pb.OrgKeyProvider, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	row, err := s.orgProvider(ctx, req.OrgID, req.ID)
	if err != nil {
		return nil, err
	}
	hasCredentials, err := row.HasCredentials()
	if err != nil {
		return nil, shared.CallError(ctx, err, "invalid key provider")
	}
	if !hasCredentials {
		return nil, preconditionFailed(ctx, "the key provider has no credentials: update it with those of the account")
	}
	return s.verifyKeyProvider(ctx, row, pb.EventType_KeyProviderVerified, "Key provider verified")
}

// UpdateKeyProvider replaces the credentials of a key provider of the org,
// after the checks of VerifyKeyProvider. Credentials that fail a check are
// not stored.
func (s *Service) UpdateKeyProvider(ctx context.Context, req *privpb.UpdateKeyProviderRequest) (*pb.OrgKeyProvider, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	row, err := s.orgProvider(ctx, req.OrgID, req.ID)
	if err != nil {
		return nil, err
	}
	row, err = s.registry.Keys().OrgProviders().WithCredentials(ctx, row, req.Credentials)
	if err != nil {
		return nil, s.orgProviderError(ctx, err)
	}
	return s.verifyKeyProvider(ctx, row, pb.EventType_KeyProviderUpdated, "Key provider updated")
}

// verifyKeyProvider checks the credentials of the row, and that they reach the
// key of an issuer that has it in the provider, then stores them. The row and
// the issuer must still be those that were checked. When only the role was
// checked since, by the scheduled task, the credentials are checked again: that
// result can be the later one, and the verification would end it.
func (s *Service) verifyKeyProvider(ctx context.Context, row *model.KeyProvider, typ pb.EventType_Enum, title string) (*pb.OrgKeyProvider, error) {
	id, orgID := row.ID.UInt64(), row.OrgID.UInt64()
	stored, err := s.storeVerified(ctx, row)
	for attempt := 1; attempt < verifyAttempts && errors.Is(err, db.ErrKeyProviderChanged); attempt++ {
		current, getErr := s.db.GetKeyProvider(ctx, orgID, id)
		if db.IsNotFound(getErr) {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, keyProviderNotFoundMsg)
		}
		if getErr != nil {
			return nil, shared.CallError(ctx, getErr, "unable to find key provider")
		}
		if !current.UpdatedAt.UTC().Equal(row.UpdatedAt.UTC()) || current.CheckedAt.UTC().Equal(row.CheckedAt.UTC()) {
			break
		}
		again := *row
		again.RoleCheck = current.RoleCheck
		again.CheckedAt = current.CheckedAt
		row = &again
		stored, err = s.storeVerified(ctx, row)
	}
	if errors.Is(err, db.ErrKeyProviderChanged) {
		return nil, preconditionFailed(ctx, keyProviderChangedMsg)
	}
	if err != nil {
		return nil, err
	}
	providers := s.registry.Keys().OrgProviders()
	err = providers.Refresh(ctx, stored)
	if err != nil {
		// the change is stored: the next use loads the row again
		providers.Forget(orgID, id)
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "load_key_provider",
			"key_provider_id", stored.ID.UnderscoreString(),
			"err", err.Error())
	}
	s.keyProviderEvent(ctx, typ, title, stored)
	return s.orgProviderPb(ctx, stored)
}

// storeVerified is one attempt of verifyKeyProvider. Its error is the one of
// the answer, except for db.ErrKeyProviderChanged, which another attempt can
// end.
func (s *Service) storeVerified(ctx context.Context, row *model.KeyProvider) (*model.KeyProvider, error) {
	id, orgID := row.ID.UInt64(), row.OrgID.UInt64()
	var issuerID uint64
	issuer, err := s.db.GetKeyProviderIssuer(ctx, orgID, id)
	switch {
	case err == nil:
		issuerID = issuer.ID.UInt64()
	case db.IsNotFound(err):
		issuer = nil
	default:
		return nil, shared.CallError(ctx, err, "unable to find the issuers of the key provider")
	}
	verified, err := s.registry.Keys().OrgProviders().Verify(ctx, row, issuer)
	if err != nil {
		return nil, s.orgProviderError(ctx, err)
	}
	stored, err := s.db.UpdateKeyProvider(ctx, &query.UpdateKeyProviderRequest{
		ID:            id,
		OrgID:         orgID,
		Version:       verified.UpdatedAt.UTC(),
		LastCheckedAt: verified.CheckedAt,
		IssuerID:      issuerID,
		Config:        verified.Config,
		Credentials:   verified.Credentials,
	})
	switch {
	case err == nil:
		return stored, nil
	case errors.Is(err, db.ErrKeyProviderChanged):
		return nil, err
	case db.IsNotFound(err):
		return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, keyProviderNotFoundMsg)
	}
	return nil, shared.CallError(ctx, err, "failed to update key provider")
}

// DeleteKeyProvider removes a key provider of the org with its credentials,
// when no issuer that is not Destroyed has its key there. It touches no key,
// and works when the deployment turned the key providers of orgs off.
func (s *Service) DeleteKeyProvider(ctx context.Context, req *privpb.DeleteKeyProviderRequest) (*emptypb.Empty, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	row, err := s.orgProvider(ctx, req.OrgID, req.ID)
	if err != nil {
		return nil, err
	}
	deleted, err := s.db.DeleteKeyProvider(ctx, row.OrgID.UInt64(), row.ID.UInt64())
	if err != nil {
		switch {
		case db.IsNotFound(err):
			return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, keyProviderNotFoundMsg)
		case errors.Is(err, db.ErrKeyProviderInUse):
			return nil, preconditionFailed(ctx, "the key provider has the key of an issuer that is not destroyed")
		}
		return nil, shared.CallError(ctx, err, "failed to delete key provider")
	}
	s.registry.Keys().OrgProviders().Forget(deleted.OrgID.UInt64(), deleted.ID.UInt64())
	s.keyProviderEvent(ctx, pb.EventType_KeyProviderDeleted, "Key provider deleted", deleted)
	return &emptypb.Empty{}, nil
}

// GetOrgKeyProviders returns every key provider of the org, oldest first,
// without the secret credentials
func (s *Service) GetOrgKeyProviders(ctx context.Context, req *privpb.GetOrgKeyProvidersRequest) (*pb.OrgKeyProvidersResponse, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	orgID, err := s.keyProviderOrg(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	rows, err := s.db.GetOrgKeyProviders(ctx, orgID.UInt64())
	if err != nil {
		return nil, shared.CallError(ctx, err, "unable to read the key providers")
	}
	res := &pb.OrgKeyProvidersResponse{
		Providers: make([]*pb.OrgKeyProvider, 0, len(rows)),
	}
	for _, row := range rows {
		p, err := s.orgProviderPb(ctx, row)
		if err != nil {
			return nil, err
		}
		res.Providers = append(res.Providers, p)
	}
	return res, nil
}

// keyProviderOrg returns the org of a request on its key providers
func (s *Service) keyProviderOrg(ctx context.Context, reqOrgID string) (xdb.ID, error) {
	err := s.requireCA(ctx)
	if err != nil {
		return xdb.ID(0), err
	}
	return s.scope.Org(ctx, reqOrgID)
}

// orgProvider returns the row of a key provider of the org of a request; one
// of another org is not found
func (s *Service) orgProvider(ctx context.Context, reqOrgID, reqID string) (*model.KeyProvider, error) {
	orgID, err := s.keyProviderOrg(ctx, reqOrgID)
	if err != nil {
		return nil, err
	}
	id, err := parseID(ctx, reqID, "ID")
	if err != nil {
		return nil, err
	}
	row, err := s.db.GetKeyProvider(ctx, orgID.UInt64(), id.UInt64())
	if err != nil {
		if db.IsNotFound(err) {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, keyProviderNotFoundMsg)
		}
		return nil, shared.CallError(ctx, err, "unable to find key provider")
	}
	return row, nil
}

// orgProviderPb converts the row of a key provider to its API message, which
// has no secret
func (s *Service) orgProviderPb(ctx context.Context, row *model.KeyProvider) (*pb.OrgKeyProvider, error) {
	res, err := s.registry.Keys().OrgProviders().Pb(row)
	if err != nil {
		return nil, shared.CallError(ctx, err, "invalid key provider")
	}
	return res, nil
}

// orgProviderError maps a failure of the key providers of the orgs. The
// messages it returns have no secret and no answer of a cloud. A provider
// that does not load is Internal, whatever its error says: the words of an
// SDK would be read as a status of the caller.
func (s *Service) orgProviderError(ctx context.Context, err error) error {
	switch {
	case errors.Is(err, core.ErrOrgKeyProvidersDisabled), errors.Is(err, core.ErrInvalidKeyProvider):
		return httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "%s", err.Error())
	case errors.Is(err, core.ErrKeyProviderAccess):
		return preconditionFailed(ctx, "%s", err.Error())
	}
	logger.ContextKV(ctx, xlog.ERROR,
		"reason", "org_key_provider",
		"err", err.Error())
	return httperror.NewGrpcFromCtx(ctx, codes.Internal, "unable to use key provider")
}

// keyProviderEvent logs a change of a key provider and records it for the
// org, with what the service signs in as and never with a secret
func (s *Service) keyProviderEvent(ctx context.Context, typ pb.EventType_Enum, title string, row *model.KeyProvider) {
	identity := "no credentials"
	cfg, err := row.GetConfig()
	if err == nil && cfg.Identity != "" {
		identity = cfg.Identity
	}
	logger.ContextKV(ctx, xlog.NOTICE,
		"status", typ.String(),
		"key_provider_id", row.ID.UnderscoreString(),
		"org_id", row.OrgID.UnderscoreString(),
		"key_provider", row.Name,
		"identity", identity)
	events.New(ctx, EventSource, typ, title).
		Org(row.OrgID).
		Reference(row.ID).
		Description("key provider %q, %s: %s", row.Name, row.Cloud.String(), identity).
		Emit(s.orgs)
}

// checkKeyProvider refuses a new issuer in a key provider of the org that is
// not the one the operation was prepared with: it was replaced, or deleted,
// since. One that a new issuer may not use any more is refused too
// (core.OrgKeyProviders.CheckNewIssuer). The transaction holds the lock of the
// org, so the provider does not change before its end. A provider of the
// deployment has no row.
func (s *Service) checkKeyProvider(ctx context.Context, tx db.AuthorityTx, orgID xdb.ID, kp *core.KeyProvider) error {
	if kp == nil || kp.RowID == 0 {
		return nil
	}
	providers := s.registry.Keys().OrgProviders()
	row, err := tx.GetKeyProvider(ctx, orgID.UInt64(), kp.RowID)
	if err != nil && !db.IsNotFound(err) {
		return shared.CallError(ctx, err, "unable to find key provider")
	}
	if err == nil {
		err = providers.CheckNewIssuer(row)
		if err != nil {
			return s.keyProviderError(ctx, err, row.Name, pb.AuthorityType_Unknown)
		}
		if row.Status == pb.KeyProviderStatus_Active && row.UpdatedAt.UTC().Equal(kp.Version) {
			return nil
		}
	}
	// the next request loads the row again
	providers.Forget(orgID.UInt64(), kp.RowID)
	return preconditionFailed(ctx, keyProviderChangedMsg)
}
