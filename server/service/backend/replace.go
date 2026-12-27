package backend

import (
	"context"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"google.golang.org/grpc/codes"
)

// labelHolders are the issuers that hold a label in a scope: at most one is
// Active and one is Pending. An Archived or Destroyed issuer holds none.
type labelHolders struct {
	label   string
	active  *model.Issuer
	pending *model.Issuer
}

// labelHolders returns the issuers that hold the label in the exact scope
func (s *Service) labelHolders(ctx context.Context, orgID, projectID xdb.ID, label string) (*labelHolders, error) {
	rows, err := s.db.GetLabelIssuers(ctx, orgID.UInt64(), projectID.UInt64(), label)
	if err != nil {
		return nil, shared.CallError(ctx, err, "unable to find issuer")
	}
	held := &labelHolders{label: label}
	for _, row := range rows {
		if row.Status == pb.IssuerStatus_Active {
			held.active = row
		} else {
			held.pending = row
		}
	}
	return held, nil
}

// checkPending checks the label of an issuer that is registered as Pending,
// which replaces nothing until it is activated
func (h *labelHolders) checkPending(ctx context.Context, replaceID string) error {
	if replaceID != "" {
		return httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "a Pending issuer replaces nothing: its activation names the issuer to replace")
	}
	if h.pending != nil {
		return labelTaken(ctx, h.label)
	}
	return nil
}

// labelTaken is the refusal of a label another issuer holds
func labelTaken(ctx context.Context, label string) error {
	return httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists, "issuer label is already registered: %s", label)
}

// replacedIssuer returns the issuer that a new Active issuer of the type
// replaces under the label, or nil when the label has no Active issuer. The
// request has to name it, so that an Active issuer is never replaced by
// accident, and it may name no other issuer. An ID the caller cannot read is
// not found. The caller needs no other access to the issuer: it is in the
// exact scope of the request, which was authorized.
func (s *Service) replacedIssuer(ctx context.Context, orgID xdb.ID, held *labelHolders, typ pb.AuthorityType_Enum, replaceID string) (*model.Issuer, error) {
	active := held.active
	if replaceID == "" {
		if active != nil {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists,
				"issuer label is already registered: %s: ReplaceID %s replaces its active issuer", held.label, active.ID.String())
		}
		return nil, nil
	}
	named, err := s.scope.Issuer(ctx, orgID, xdb.ID(0), replaceID, pb.CA_GetIssuer_FullMethodName)
	if err != nil {
		return nil, err
	}
	if active == nil || active.ID.UInt64() != named.ID.UInt64() {
		return nil, preconditionFailed(ctx, "issuer %s is not the active issuer with the label %s", named.ID.String(), held.label)
	}
	if active.Type != typ {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument,
			"issuer %s has the type %s: an issuer of another type does not replace it, archive it first", active.ID.String(), active.Type.String())
	}
	return active, nil
}

// inheritedConfig returns the settings a new issuer without any takes from
// the Active issuer with its label: they decide what is signed under the
// label. It is empty, and not nil, when that issuer has none. An AIA or CRL
// address without the issuer in it may be the one of the old issuer, where the
// new certificates would find the certificate or the CRL of another key, so it
// is not copied. An OCSP request names its issuer, so one address may serve
// several issuers and is copied, unless it has the key identifier of the old
// issuer: that address answers for no other one.
func inheritedConfig(ctx context.Context, active *model.Issuer) (*pb.IssuerConfig, error) {
	cfg, err := active.GetConfig()
	if err != nil {
		return nil, shared.CallError(ctx, err, "invalid issuer")
	}
	// the rule the issuer reports as its UninheritedURLs
	uninherited := pbconv.UninheritedURLs(cfg, active.Skid)
	for _, field := range uninherited {
		if field != pb.IssuerURLField_OcspURL {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument,
				"invalid config: %s of issuer %s is one fixed address, which is not copied: the request needs a Config", field.String(), active.ID.String())
		}
	}
	if len(uninherited) > 0 {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument,
			"invalid config: OcspURL of issuer %s is the address of that issuer, which is not copied: the request needs a Config", active.ID.String())
	}
	return cfg, nil
}

// checkNewKey refuses a certificate for the key of the issuer that the
// operation replaces, if any: the replaced issuer keeps its key until it is
// destroyed, which would take the key of the new one. The keys are compared and
// not their identifiers, since one key has several.
func checkNewKey(ctx context.Context, old, row *model.Issuer) error {
	if old == nil {
		return nil
	}
	oldCrt, err := certutil.ParseFromPEM([]byte(old.Pem))
	if err != nil {
		return shared.CallError(ctx, err, "invalid issuer certificate")
	}
	crt, err := certutil.ParseFromPEM([]byte(row.Pem))
	if err != nil {
		return shared.CallError(ctx, err, "invalid issuer certificate")
	}
	if core.PublicKeysEqual(oldCrt.PublicKey, crt.PublicKey) {
		return httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists, "issuer key is already registered: a renewal needs a new key")
	}
	return nil
}

// checkResponder refuses the settings of an issuer that replaces another one,
// if any, when the CA could not load it for its delegated OCSP responder: it
// would sign nothing, and the replaced issuer does not come back. The settings
// are the ones of the request, or the ones a Pending issuer has.
func (s *Service) checkResponder(ctx context.Context, old, row *model.Issuer) error {
	if old == nil {
		return nil
	}
	return s.checkLoads(ctx, row)
}

// checkLoads refuses the settings of an issuer when the CA could not load it
// with them for its delegated OCSP responder: it would sign no certificate and
// no CRL either. It is the check of a request; checkStored is the one of its
// transaction.
func (s *Service) checkLoads(ctx context.Context, row *model.Issuer) error {
	err := checkIssuerResponder(ctx, s.db, row)
	switch {
	case err == nil:
		return nil
	case !errors.Is(err, core.ErrInvalidIssuerRequest):
		return shared.CallError(ctx, err, "unable to check the settings of the issuer")
	case row.Status == pb.IssuerStatus_Pending:
		return preconditionFailed(ctx, "invalid config of issuer %s: %s", row.ID.String(), err.Error())
	}
	return httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid config: %s", err.Error())
}

// checkStored is checkLoads for an issuer as an operation stored it, or is about
// to make a key for it, in the transaction of the operation, where no profile
// changes: the profile or the issuer may have changed since the request was
// checked
func checkStored(ctx context.Context, tx db.AuthorityTx, row *model.Issuer) error {
	err := checkIssuerResponder(ctx, tx, row)
	if err == nil {
		return nil
	}
	if !errors.Is(err, core.ErrInvalidIssuerRequest) {
		return shared.CallError(ctx, err, "unable to check the settings of the issuer")
	}
	return preconditionFailed(ctx, "invalid config of issuer %s: %s", row.Label, err.Error())
}

// checkIssuerResponder checks the settings of the issuer with the profile that
// its responder resolves to in the store, and not in the registry, which may
// have one that another instance changed (core.CheckResponderProfile)
func checkIssuerResponder(ctx context.Context, store profileFinder, row *model.Issuer) error {
	cfg, err := row.GetConfig()
	if err != nil {
		return err
	}
	if cfg.DelegatedOcspProfile == "" {
		return nil
	}
	p, err := resolvedProfile(ctx, store, row.OrgID, row.ProjectID, cfg.DelegatedOcspProfile)
	if err != nil {
		return errors.WithMessagef(err, "delegated OCSP profile %q", cfg.DelegatedOcspProfile)
	}
	return core.CheckResponderProfile(row.Label, cfg, p)
}

// previewReplaced shows the approvers the issuer that the operation replaces,
// if any, by the digest of its certificate too
func previewReplaced(p *pb.CeremonyPreview, old *model.Issuer) {
	if old == nil {
		return
	}
	p.ReplaceID = old.ID.String()
	p.ReplaceSha256 = old.Sha256
}

// previewActive shows the approvers of the key of a Pending issuer the Active
// issuer with its label, if any, by the digest of its certificate too: the new
// key is a renewal. Nothing is replaced until the activation names the issuer.
func previewActive(p *pb.CeremonyPreview, active *model.Issuer) {
	if active == nil {
		return
	}
	p.ActiveID = active.ID.String()
	p.ActiveSha256 = active.Sha256
}

// archiveReplaced archives the issuer that the operation replaces, if any,
// before the new one takes its label. It is refused when another call changed
// it since it was checked.
func archiveReplaced(ctx context.Context, tx db.AuthorityTx, old *model.Issuer) error {
	if old == nil {
		return nil
	}
	_, err := tx.ArchiveIssuer(ctx, old.OrgID.UInt64(), old.ID.UInt64())
	if err != nil {
		if xdb.IsNotFoundError(err) {
			return preconditionFailed(ctx, "issuer %s is no longer active", old.ID.String())
		}
		return shared.CallError(ctx, err, "failed to archive issuer")
	}
	return nil
}

// issuerReplaced records, once the operation is committed, that the issuer was
// archived for the one that has its label now
func (s *Service) issuerReplaced(ctx context.Context, old, by *model.Issuer) {
	if old == nil {
		return
	}
	s.registry.InvalidateIssuer(old)
	logger.ContextKV(ctx, xlog.NOTICE,
		"status", "issuer_replaced",
		"issuer_id", old.ID.UnderscoreString(),
		"org_id", old.OrgID.UnderscoreString(),
		"project_id", old.ProjectID.UnderscoreString(),
		"issuer", old.Label,
		"replaced_by", by.ID.UnderscoreString())
	events.New(ctx, EventSource, pb.EventType_IssuerUpdated, "Issuer updated").
		Org(old.OrgID).
		Project(old.ProjectID).
		Reference(old.ID).
		Description("issuer %q archived: replaced by issuer %s", old.Label, by.ID.String()).
		Emit(s.orgs)
}
