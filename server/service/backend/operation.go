package backend

import (
	"cmp"
	"context"
	"crypto/x509"
	"encoding/json"
	"fmt"
	"strconv"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/trustyca/internal/metricskey"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

const (
	// reservedLabelMsg refuses a label of an issuer of an org that starts
	// as the labels of the rows of upstream CAs do
	reservedLabelMsg = "invalid label: the prefix " + core.UpstreamLabelPrefix + " is reserved for upstream CAs"
	// upstreamConfigMsg refuses the settings of an issuer on the row of an
	// upstream CA
	upstreamConfigMsg = "invalid config: an upstream CA has one setting, CrlRenewal"
)

// operation is a request on an authority that passed every check that
// changes nothing: the request of a direct call, or the frozen request of a
// ceremony. The same checks prepare it for a direct call, when a ceremony
// is created and again when it is executed, as the caller of that moment,
// so a ceremony runs nothing its executor could not ask for and nothing
// the state no longer allows.
type operation interface {
	// scope returns the org and the project whose approval policy the
	// operation is under: the scope of the issuer it makes, acts on or
	// signs with
	scope() (orgID, projectID xdb.ID)
	// label names the operation in a list of ceremonies
	label() string
	// preview returns what the operation would sign or install, for the
	// people who approve it; nothing is made and nothing is signed
	preview(ctx context.Context) (*pb.CeremonyPreview, error)
	// run performs the operation
	run(ctx context.Context, tx db.AuthorityTx) (*operationResult, error)
}

// operationResult is what an operation made or changed
type operationResult struct {
	// afterCommit publishes changes only after the operation and its result are durable.
	afterCommit func()
	// discard removes what the operation made outside the database, when the
	// transaction rolled back; nil when it made nothing. An operation that
	// fails after it made something returns it with the error.
	discard func()
	// refID is the issuer, the certificate record or the policy
	refID xdb.ID
	// issuer of an operation on an issuer
	issuer *pb.Issuer
	// issuerCertificate of a signing step
	issuerCertificate *pb.IssuerCertificateResponse
	// policy of a policy change
	policy *pb.ApprovalPolicy
}

// direct runs an operation its caller asked for directly: the policy of
// its scope must let one person act, else a ceremony is required
func (s *Service) direct(ctx context.Context, op operation) (*operationResult, error) {
	res, _, err := s.runOperation(ctx, op, nil, 0, "")
	return res, err
}

// detachedTimeout bounds the work that does not end with the request
const detachedTimeout = 10 * time.Second

// detached returns a context for the work that an operation leaves behind
// whatever happens to its request: the record of a failed execution and the
// removal of a key. The deadline of the request may be what ended the
// operation, or expire right after its commit. The caller is kept.
func detached(ctx context.Context) (context.Context, context.CancelFunc) {
	return context.WithTimeout(context.WithoutCancel(ctx), detachedTimeout)
}

// destroyKey removes the key of an issuer that no row references from its
// provider, when the provider manages keys. A failure is logged with the
// provider: the key is then left for the operator to remove.
func (s *Service) destroyKey(ctx context.Context, row *model.Issuer) error {
	ctx, cancel := detached(ctx)
	defer cancel()
	err := s.registry.Keys().Destroy(ctx, row)
	if err != nil {
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "destroy_key",
			"issuer_id", row.ID.UnderscoreString(),
			"issuer", row.Label,
			"key_provider", row.KeyProvider,
			"err", err.Error())
	}
	return err
}

// What the event of a destroyed issuer says of its key, after the status
const (
	keyRemovedNote  = "; its key was removed from the key provider %q"
	keyLeftNote     = "; the key provider %q removes no keys: the key is left with it"
	keyNotAskedNote = "; its key is left in the key provider %q, which was not asked to remove it"
)

const (
	// keyNotRemoved is the answer for an issuer whose key its provider did
	// not remove, for a reason that may pass; the log has it
	keyNotRemoved = "unable to remove the key of the issuer from its key provider: the issuer is still archived"
	// keyRefused is the answer for an issuer whose key its provider refuses
	// to remove, with the reason (core.ProviderRefusal)
	keyRefused = "the key of the issuer is not removed from its key provider (%s): the issuer is still archived"
)

// keyRemoval finds the provider that has the key of an issuer that is being
// destroyed, before the transaction that changes the status is opened: a key
// provider of the org that is not in memory is read from its row, which
// inside the transaction would take a second connection while the first one
// waits for it. It returns the removal for removeKey, or what the event says
// of a key that is not removed. A software key has no provider copy and no
// note: the row clears it. A provider that removes no keys does not stop the
// destruction: the event says that the key is left with it. Every other
// failure is the one of keyRemovalError.
func (s *Service) keyRemoval(ctx context.Context, row *model.Issuer) (core.KeyRemoval, string, error) {
	remove, err := s.registry.Keys().Removal(ctx, row)
	if err == nil {
		return remove, "", nil
	}
	if errors.Is(err, core.ErrKeysNotManaged) {
		logKeyNotRemoved(ctx, xlog.WARNING, row, err)
		return nil, fmt.Sprintf(keyLeftNote, row.KeyProvider), nil
	}
	return nil, "", keyRemovalError(ctx, row, err)
}

// keyRemovalError logs why the key of an issuer that is being destroyed stays
// in its provider, and returns the answer. A refusal of the provider, or a
// provider that this deployment does not have, is a precondition with its
// reason: the same request fails until somebody changes something there, or
// the caller answers for the key (UpdateIssuerRequest.LeaveKey). Any other
// failure is Unavailable: the request is repeated.
func keyRemovalError(ctx context.Context, row *model.Issuer, err error) error {
	logKeyNotRemoved(ctx, xlog.ERROR, row, err)
	if reason, refused := core.ProviderRefusal(err); refused {
		return preconditionFailed(ctx, keyRefused, reason)
	}
	return httperror.NewGrpcFromCtx(ctx, codes.Unavailable, keyNotRemoved)
}

// removeKey removes the key of an issuer that is being destroyed from its
// provider (keyRemoval), inside the transaction that changes the status and
// before it commits, and returns what the event says of the key.
//
// A key that the provider has no more counts as removed (core.Keys.Destroy),
// so the request is repeated after a failure: of the provider, which leaves
// the issuer Archived with its key, or of the commit, which leaves it
// Archived without one. A failure of the provider is the one of
// keyRemovalError. The request bounds the call: a request that ended removes
// nothing.
func (s *Service) removeKey(ctx context.Context, row *model.Issuer, remove core.KeyRemoval) (string, error) {
	err := remove(ctx)
	if err != nil {
		return "", keyRemovalError(ctx, row, err)
	}
	return fmt.Sprintf(keyRemovedNote, row.KeyProvider), nil
}

// logKeyNotRemoved logs why the key of an issuer stays in its provider
func logKeyNotRemoved(ctx context.Context, level xlog.LogLevel, row *model.Issuer, err error) {
	logger.ContextKV(ctx, level,
		"reason", "destroy_key",
		"issuer_id", row.ID.UnderscoreString(),
		"issuer", row.Label,
		"key_provider", row.KeyProvider,
		"err", err.Error())
}

// txPreparer is an operation that reads, before its transaction is opened,
// what its run needs of the rows that the transaction does not change: a
// read in the run that is not made on the transaction takes a second
// connection while the transaction holds one
type txPreparer interface {
	// beforeTx is called once, before the transaction of run
	beforeTx(ctx context.Context) error
}

// runOperation commits the mutation and its result together. A failed
// completion (including a lost lease) rolls back every database write, and
// what the operation made outside the database is discarded. It is kept
// when the commit itself fails: the commit may have succeeded without its
// answer, and the key of a registered issuer cannot be made again.
func (s *Service) runOperation(ctx context.Context, op operation, claim *model.Ceremony, approved uint32, email string) (*operationResult, *model.Ceremony, error) {
	orgID, _ := op.scope()
	_, changePolicy := op.(*setPolicyOp)
	var res *operationResult
	var done *model.Ceremony
	var opErr error
	var rolledBack bool
	if p, ok := op.(txPreparer); ok {
		err := p.beforeTx(ctx)
		if err != nil {
			return nil, nil, err
		}
	}
	err := s.db.WithAuthorityTx(ctx, orgID.UInt64(), changePolicy, func(tx db.AuthorityTx) (err error) {
		defer func() { rolledBack = err != nil }()
		opErr = checkPolicy(ctx, tx, op, approved)
		if opErr != nil {
			return opErr
		}
		res, opErr = op.run(ctx, tx)
		if opErr != nil || claim == nil {
			return opErr
		}
		done, err = tx.CompleteCeremony(ctx, &query.CompleteCeremonyRequest{
			ID:          claim.ID.UInt64(),
			OrgID:       claim.OrgID.UInt64(),
			Status:      pb.CeremonyStatus_Executed,
			RefID:       res.refID.UInt64(),
			ExecutedBy:  email,
			LockedUntil: claim.LockedUntil,
		})
		return err
	})
	if err != nil {
		if rolledBack && res != nil && res.discard != nil {
			res.discard()
		}
		if opErr != nil {
			return nil, nil, opErr
		}
		if errors.Is(err, db.ErrCeremonyState) {
			return nil, nil, preconditionFailed(ctx, "the ceremony claim is no longer current")
		}
		return nil, nil, shared.CallError(ctx, err, "failed to commit authority operation")
	}
	res.afterCommit()
	return res, done, nil
}

// authorityTx runs a change that is under no approval policy in a transaction
// with the lock of the org, shared with the operations or exclusive
// (db.CaDb.WithAuthorityTx), and returns the error of the change as it is
func (s *Service) authorityTx(ctx context.Context, orgID xdb.ID, exclusive bool, change func(tx db.AuthorityTx) error) error {
	var changeErr error
	err := s.db.WithAuthorityTx(ctx, orgID.UInt64(), exclusive, func(tx db.AuthorityTx) error {
		changeErr = change(tx)
		return changeErr
	})
	if changeErr != nil {
		return changeErr
	}
	if err != nil {
		return shared.CallError(ctx, err, "failed to commit change")
	}
	return nil
}

// registerIssuerOp is a checked RegisterIssuer request
type registerIssuerOp struct {
	s   *Service
	req *core.IssuerRequest
	// profileLabel is the CA profile that signs: of the root itself, or of
	// the parent
	profileLabel string
	// profile of a root
	profile *authorityProfile
	// parent of an issuer a parent of the scope signs
	parent *core.Resolution
	// replaces is the Active issuer that has the label; nil when there is none
	replaces *model.Issuer
	// active is the Active issuer with the label of an issuer that is
	// registered as Pending, which replaces nothing; nil when there is none
	active *model.Issuer
	// candidate is the issuer before it has a key: its scope, its label and
	// its settings
	candidate *model.Issuer
	// certificate is what a root or a parent of the scope would sign, built
	// without a key and without a signature when the request was checked
	// (checkRequest); nil for a Pending issuer, which has no certificate yet
	certificate *x509.Certificate
}

// prepareRegisterIssuer checks a RegisterIssuer request: its fields, its
// scope, the key provider, the parent and the CA profile, and that the
// label is free in the scope or the request names the Active issuer that has
// it, and that the CA can load an issuer that replaces another one, so that no
// key is made for an issuer that cannot be registered or cannot sign. A request
// without settings gets the ones of the Active issuer with the label. Last,
// with the scope, the parent and the profile known, it builds what the
// registration would make and store without a key (checkRequest): a value of
// the request that fails the certificate request or its signature, or that
// makes a row the registry does not store, is refused here, where nothing is
// written and no key is made.
func (s *Service) prepareRegisterIssuer(ctx context.Context, req *privpb.RegisterIssuerRequest) (*registerIssuerOp, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	err := s.requireCA(ctx)
	if err != nil {
		return nil, err
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing label")
	}
	if len(label) > model.MaxLenForLabel {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid label length")
	}
	if strings.HasPrefix(label, core.UpstreamLabelPrefix) {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, reservedLabelMsg)
	}
	if req.Type == pb.AuthorityType_Unknown {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing type")
	}
	if req.Type == pb.AuthorityType_Root && req.ParentID != "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "a Root issuer is self-signed: parent ID is not allowed")
	}
	if req.Subject == nil || (req.Subject.CommonName == "" && len(req.Subject.Names) == 0) {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing subject")
	}
	if _, _, err := core.KeySpec(req.KeySpec); err != nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "%s", err.Error())
	}
	extensions, err := pbconv.ExtensionsFromPb(req.Extensions)
	if err != nil {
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
	held, err := s.labelHolders(ctx, orgID, projectID, label)
	if err != nil {
		return nil, err
	}
	var replaces, active *model.Issuer
	if req.ParentID == "" && req.Type != pb.AuthorityType_Root {
		err = held.checkPending(ctx, req.ReplaceID)
		active = held.active
	} else {
		replaces, err = s.replacedIssuer(ctx, orgID, held, req.Type, req.ReplaceID)
	}
	if err != nil {
		return nil, err
	}
	if req.Config == nil && held.active != nil {
		// in the request, so that a ceremony shows and freezes them
		req.Config, err = inheritedConfig(ctx, held.active)
		if err != nil {
			return nil, err
		}
	}
	if _, err := pbconv.IssuerConfigFromPb(label, req.Config); err != nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid config: %s", err.Error())
	}
	if err := core.CheckOCSPSigner(req.Config); err != nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid config: %s", err.Error())
	}
	if err := s.checkIssuerURLs(ctx, req.Config, nil); err != nil {
		return nil, err
	}
	candidate := &model.Issuer{
		OrgID:     orgID,
		ProjectID: projectID,
		Label:     label,
	}
	err = candidate.SetConfig(req.Config)
	if err != nil {
		return nil, httperror.InvalidRequest("invalid config").WithCause(err).WithContext(ctx)
	}
	err = s.checkResponder(ctx, replaces, candidate)
	if err != nil {
		return nil, err
	}
	prov, err := s.registry.Keys().Provider(ctx, req.KeyProvider, orgID, req.Type)
	if err != nil {
		return nil, s.keyProviderError(ctx, err, req.KeyProvider, req.Type)
	}

	op := &registerIssuerOp{
		s: s,
		req: &core.IssuerRequest{
			OrgID:      orgID,
			ProjectID:  projectID,
			Label:      label,
			Type:       req.Type,
			Subject:    subjectOf(req.Subject),
			SAN:        req.SAN,
			Extensions: extensions,
			KeySpec:    req.KeySpec,
			Provider:   prov,
			Config:     req.Config,
		},
		profileLabel: req.Profile,
		replaces:     replaces,
		active:       active,
		candidate:    candidate,
	}
	switch {
	case req.ParentID != "":
		if req.Profile == "" {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing profile")
		}
		op.parent, err = s.parentIssuer(ctx, orgID, projectID, req.ParentID, req.Profile)
		if err != nil {
			return nil, err
		}
	case req.Type == pb.AuthorityType_Root:
		if req.Profile == "" {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing profile")
		}
		op.profile, err = s.caProfile(ctx, orgID, projectID, req.Profile)
		if err != nil {
			return nil, err
		}
	}
	err = op.checkRequest(ctx)
	if err != nil {
		return nil, err
	}
	return op, nil
}

// checkRequest builds what the registration would make, without a key in the
// key provider and without a signature: the certificate of a root
// (core.PreviewRootIssuer) or of an issuer a parent of the scope signs
// (core.PreviewSignedIssuer), the certificate request of a Pending issuer
// (core.PreviewPendingIssuer), and with each the row of the issuer, which is
// validated as the DB validates it before it stores it
// (model.Issuer.Validate). They run the code that makes the issuer, over a
// key that is not the one of an issuer, so what the request causes and would
// refuse it after its key was made refuses it here, with the same answer for
// a direct call and for a ceremony, at its creation and at its execution: a
// name of SAN that does not parse, an extension without a value, one whose
// value or identifier does not encode or does not read back, one that the CA
// profile does not allow, a subject that does not encode, a common name, a
// name of SAN or a key algorithm that the CA profile refuses, and a subject
// or settings that the row does not hold (no value, too long, a NUL
// character). The certificate is kept for the preview of a ceremony.
//
// It does not know what needs the key or the provider (the key, its
// reference, the signature), what changes after it (the parent, the profile,
// the label) and what the database alone decides (a key or a root that is
// registered already): run fails on those, after the key is made.
func (op *registerIssuerOp) checkRequest(ctx context.Context) error {
	var err error
	switch {
	case op.parent != nil:
		op.certificate, err = core.PreviewSignedIssuer(ctx, op.req, op.parent)
	case op.req.Type == pb.AuthorityType_Root:
		op.certificate, err = core.PreviewRootIssuer(op.req, op.profileLabel, op.profile)
	default:
		_, err = core.PreviewPendingIssuer(ctx, op.req)
	}
	if err != nil {
		return op.s.issuerError(ctx, err)
	}
	return nil
}

func (op *registerIssuerOp) scope() (xdb.ID, xdb.ID) {
	return op.req.OrgID, op.req.ProjectID
}

func (op *registerIssuerOp) label() string {
	return op.req.Label
}

// preview shows the certificate of a root, or of an issuer a parent of the
// scope signs, that the checks of the request built without a key and
// without a signature (checkRequest); a Pending issuer has no certificate
// yet, so its preview is its subject and its key, of a request that those
// checks built too
func (op *registerIssuerOp) preview(ctx context.Context) (*pb.CeremonyPreview, error) {
	var p *pb.CeremonyPreview
	switch {
	case op.parent != nil:
		p = core.CertificatePreview(op.certificate)
		p.SignerID = op.parent.Row.ID.String()
		p.SignerLabel = op.parent.Row.Label
		p.Profile = op.profileLabel
	case op.req.Type == pb.AuthorityType_Root:
		p = core.CertificatePreview(op.certificate)
		p.Profile = op.profileLabel
	default:
		algo, size, err := core.KeySpec(op.req.KeySpec)
		if err != nil {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "%s", err.Error())
		}
		subject := op.req.Subject.Name()
		p = &pb.CeremonyPreview{
			Subject:      subject.String(),
			IsCA:         true,
			PathLen:      -1,
			KeyAlgorithm: algo + " " + strconv.Itoa(size),
		}
	}
	p.IssuerLabel = op.req.Label
	p.KeyProvider = op.req.Provider.Name
	previewReplaced(p, op.replaces)
	previewActive(p, op.active)
	return p, nil
}

// run makes the key in the key provider, with the certificate of a root or
// of an issuer its parent signs, or the request of a Pending issuer, and
// registers the issuer. The request and its row were built without a key
// when the request was checked (checkRequest), so what fails from the key on
// is what needs the key, changed since or is the database's to say: the key
// provider and the reference of the key it returns, the signature, a parent
// or a profile that changed, the issuer that is replaced, a label, a key or
// a root that another issuer has. The key is discarded then: by the
// constructor of the issuer before there is a row, and after that by
// runOperation with the result returned here, once the transaction is rolled
// back. The commit comes after run: when it fails its outcome is not known,
// and runOperation keeps the key of an issuer that may be registered.
func (op *registerIssuerOp) run(ctx context.Context, tx db.AuthorityTx) (*operationResult, error) {
	s := op.s
	keys := s.registry.Keys()
	// before the key is made
	err := s.checkKeyProvider(ctx, tx, op.req.OrgID, op.req.Provider)
	if err != nil {
		return nil, err
	}
	if op.replaces != nil {
		err = checkStored(ctx, tx, op.candidate)
		if err != nil {
			return nil, err
		}
	}
	var row *model.Issuer
	switch {
	case op.parent != nil:
		row, err = keys.NewSignedIssuer(ctx, op.req, op.parent)
	case op.req.Type == pb.AuthorityType_Root:
		row, err = keys.NewRootIssuer(ctx, op.req, op.profileLabel, op.profile)
	default:
		row, err = keys.NewPendingIssuer(ctx, op.req)
	}
	if err != nil {
		return nil, s.issuerError(ctx, err)
	}

	// the key was made for this row: without it nothing references the key
	discard := func() { _ = s.destroyKey(ctx, row) }
	// after the key is made: the row is not locked while the provider works
	err = archiveReplaced(ctx, tx, op.replaces)
	if err != nil {
		return &operationResult{discard: discard}, err
	}
	registered, err := registerIssuer(ctx, tx, row)
	if err != nil {
		return &operationResult{discard: discard}, err
	}
	res, err := s.issuerResult(ctx, registered, func() {
		s.registry.InvalidateIssuer(registered)
		logger.ContextKV(ctx, xlog.NOTICE,
			"status", "issuer_registered",
			"issuer_id", registered.ID.UnderscoreString(),
			"org_id", registered.OrgID.UnderscoreString(),
			"project_id", registered.ProjectID.UnderscoreString(),
			"issuer", registered.Label,
			"type", registered.Type.String(),
			"issuer_status", registered.Status.String(),
			"skid", registered.Skid,
			"key_provider", registered.KeyProvider)
		events.New(ctx, EventSource, pb.EventType_IssuerRegistered, "Issuer registered").
			Org(registered.OrgID).
			Project(registered.ProjectID).
			Reference(registered.ID).
			Description("issuer %q registered with status %s", registered.Label, registered.Status.String()).
			Emit(s.orgs)
		s.issuerReplaced(ctx, op.replaces, registered)
	})
	if err != nil {
		return &operationResult{discard: discard}, err
	}
	res.discard = discard
	return res, nil
}

// issuerResult returns the result of an operation on an issuer
func (s *Service) issuerResult(ctx context.Context, row *model.Issuer, afterCommit func()) (*operationResult, error) {
	issuer, err := s.issuerPb(ctx, row)
	if err != nil {
		return nil, err
	}
	return &operationResult{
		refID:       row.ID,
		issuer:      issuer,
		afterCommit: afterCommit,
	}, nil
}

// importIssuerOp is a checked ImportIssuer request: the row of the issuer,
// with its certificate chain verified and its key found in its provider,
// and the rows of the CAs above it
type importIssuerOp struct {
	s        *Service
	row      *model.Issuer
	upstream []*model.Issuer
	// keyProvider is the provider of the org that has the key; nil when it is
	// one of the deployment
	keyProvider *core.KeyProvider
	// replaces is the Active issuer that has the label; nil when there is none
	replaces *model.Issuer
}

// prepareImportIssuer checks an ImportIssuer request: its fields, its
// scope, that the chain verifies and that the key is the one of the
// certificate, in a provider that admits the org, and that the label is
// free or the request names the Active issuer that has it, which has another
// key. A request without settings gets the ones of that issuer.
func (s *Service) prepareImportIssuer(ctx context.Context, req *privpb.ImportIssuerRequest) (*importIssuerOp, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	err := s.requireCA(ctx)
	if err != nil {
		return nil, err
	}
	label := strings.TrimSpace(req.Label)
	if label == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing label")
	}
	if len(label) > model.MaxLenForLabel {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid label length")
	}
	if strings.HasPrefix(label, core.UpstreamLabelPrefix) {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, reservedLabelMsg)
	}
	if req.Type == pb.AuthorityType_Unknown {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing type")
	}
	if req.Certificate == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing certificate")
	}
	if (req.KeyURI == "") == (req.KeyPem == "") {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "either key URI or key PEM is required")
	}
	orgID, err := s.scope.Org(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	projectID, err := s.scope.Project(ctx, orgID, req.ProjectID)
	if err != nil {
		return nil, err
	}
	held, err := s.labelHolders(ctx, orgID, projectID, label)
	if err != nil {
		return nil, err
	}
	replaces, err := s.replacedIssuer(ctx, orgID, held, req.Type, req.ReplaceID)
	if err != nil {
		return nil, err
	}
	if req.Config == nil && held.active != nil {
		// in the request, so that a ceremony shows and freezes them
		req.Config, err = inheritedConfig(ctx, held.active)
		if err != nil {
			return nil, err
		}
	}
	err = s.checkIssuerURLs(ctx, req.Config, nil)
	if err != nil {
		return nil, err
	}

	var kp *core.KeyProvider
	if req.KeyProvider != "" {
		if req.KeyURI == "" {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "a key provider has the key of a key URI: key PEM is not allowed")
		}
		kp, err = s.registry.Keys().Provider(ctx, req.KeyProvider, orgID, req.Type)
		if err != nil {
			return nil, s.keyProviderError(ctx, err, req.KeyProvider, req.Type)
		}
	}
	row, err := s.registry.Keys().ImportIssuer(ctx, &core.ImportRequest{
		OrgID:         orgID,
		ProjectID:     projectID,
		Label:         label,
		Type:          req.Type,
		Certificate:   req.Certificate,
		Intermediates: req.Intermediates,
		Root:          req.Root,
		KeyURI:        req.KeyURI,
		KeyPEM:        req.KeyPem,
		Provider:      kp,
		Config:        req.Config,
	})
	if err != nil {
		return nil, s.issuerKeyError(ctx, err, "failed to import issuer")
	}
	err = checkNewKey(ctx, replaces, row)
	if err != nil {
		return nil, err
	}
	err = s.checkResponder(ctx, replaces, row)
	if err != nil {
		return nil, err
	}
	upstream, err := upstreamIssuers(ctx, row)
	if err != nil {
		return nil, err
	}
	err = checkNotRevoked(ctx, s.db, row)
	if err != nil {
		return nil, err
	}
	return &importIssuerOp{
		s:           s,
		row:         row,
		upstream:    upstream,
		keyProvider: kp,
		replaces:    replaces,
	}, nil
}

func (op *importIssuerOp) scope() (xdb.ID, xdb.ID) {
	return op.row.OrgID, op.row.ProjectID
}

func (op *importIssuerOp) label() string {
	return op.row.Label
}

// preview shows the certificate the import installs
func (op *importIssuerOp) preview(ctx context.Context) (*pb.CeremonyPreview, error) {
	p, err := issuerCertificatePreview(ctx, op.row)
	if err != nil {
		return nil, err
	}
	p.IssuerLabel = op.row.Label
	p.KeyProvider = op.row.KeyProvider
	previewReplaced(p, op.replaces)
	return p, nil
}

// run registers the imported issuer
func (op *importIssuerOp) run(ctx context.Context, tx db.AuthorityTx) (*operationResult, error) {
	s := op.s
	err := lockIssuerKeys(ctx, tx, op.row, op.upstream)
	if err != nil {
		return nil, err
	}
	err = s.checkKeyProvider(ctx, tx, op.row.OrgID, op.keyProvider)
	if err != nil {
		return nil, err
	}
	err = archiveReplaced(ctx, tx, op.replaces)
	if err != nil {
		return nil, err
	}
	registered, err := registerIssuer(ctx, tx, op.row)
	if err != nil {
		return nil, err
	}
	if op.replaces != nil {
		err = checkStored(ctx, tx, registered)
		if err != nil {
			return nil, err
		}
	}
	upstream, err := registerUpstream(ctx, tx, op.upstream)
	if err != nil {
		return nil, err
	}
	err = checkNotRevoked(ctx, tx, op.row)
	if err != nil {
		return nil, err
	}
	return s.issuerResult(ctx, registered, func() {
		s.registry.InvalidateIssuer(registered)
		s.upstreamRegistered(ctx, registered, upstream)
		logger.ContextKV(ctx, xlog.NOTICE,
			"status", "issuer_imported",
			"issuer_id", registered.ID.UnderscoreString(),
			"org_id", registered.OrgID.UnderscoreString(),
			"project_id", registered.ProjectID.UnderscoreString(),
			"issuer", registered.Label,
			"type", registered.Type.String(),
			"skid", registered.Skid,
			"key_provider", registered.KeyProvider)
		events.New(ctx, EventSource, pb.EventType_IssuerRegistered, "Issuer imported").
			Org(registered.OrgID).
			Project(registered.ProjectID).
			Reference(registered.ID).
			Description("issuer %q imported", registered.Label).
			Emit(s.orgs)
		s.issuerReplaced(ctx, op.replaces, registered)
	})
}

// issuerCertificatePreview returns the preview of the certificate of an
// issuer row with its digest
func issuerCertificatePreview(ctx context.Context, row *model.Issuer) (*pb.CeremonyPreview, error) {
	crt, err := certutil.ParseFromPEM([]byte(row.Pem))
	if err != nil {
		return nil, shared.CallError(ctx, err, "invalid issuer certificate")
	}
	p := core.CertificatePreview(crt)
	p.Sha256 = core.CertificateSha256(crt)
	return p, nil
}

// activateIssuerOp is a checked ActivateIssuer request: the Pending issuer
// and its row with the certificate, which is for its key and whose chain
// verifies
type activateIssuerOp struct {
	s         *Service
	row       *model.Issuer
	activated *model.Issuer
	// upstream are the rows of the CAs above the issuer
	upstream []*model.Issuer
	// replaces is the Active issuer that has the label; nil when there is none
	replaces *model.Issuer
}

// prepareActivateIssuer checks an ActivateIssuer request: the issuer is a
// Pending one of the scope the caller may activate, the request names the
// Active issuer that has its label, if any, and the certificate is for its
// key, with a chain that verifies. When it replaces an issuer, the key is not
// the one of that issuer and the CA can load it with the settings it has.
func (s *Service) prepareActivateIssuer(ctx context.Context, req *privpb.ActivateIssuerRequest) (*activateIssuerOp, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	err := s.requireCA(ctx)
	if err != nil {
		return nil, err
	}
	if req.Certificate == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing certificate")
	}
	orgID, err := s.scope.Org(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	projectID, err := s.scope.RequestProject(ctx, orgID, req.ProjectID)
	if err != nil {
		return nil, err
	}
	row, err := s.scope.Issuer(ctx, orgID, projectID, req.ID, pb.CA_ActivateIssuer_FullMethodName)
	if err != nil {
		return nil, err
	}
	if row.Status != pb.IssuerStatus_Pending {
		return nil, preconditionFailed(ctx, "issuer is not pending")
	}
	held, err := s.labelHolders(ctx, row.OrgID, row.ProjectID, row.Label)
	if err != nil {
		return nil, err
	}
	replaces, err := s.replacedIssuer(ctx, orgID, held, row.Type, req.ReplaceID)
	if err != nil {
		return nil, err
	}
	activated, err := s.registry.Keys().ActivatedIssuer(ctx, row, req.Certificate, req.Intermediates, req.Root)
	if err != nil {
		return nil, s.issuerKeyError(ctx, err, "failed to activate issuer")
	}
	err = checkNewKey(ctx, replaces, activated)
	if err != nil {
		return nil, err
	}
	err = s.checkResponder(ctx, replaces, row)
	if err != nil {
		return nil, err
	}
	upstream, err := upstreamIssuers(ctx, activated)
	if err != nil {
		return nil, err
	}
	err = checkNotRevoked(ctx, s.db, activated)
	if err != nil {
		return nil, err
	}
	return &activateIssuerOp{
		s:         s,
		row:       row,
		activated: activated,
		upstream:  upstream,
		replaces:  replaces,
	}, nil
}

func (op *activateIssuerOp) scope() (xdb.ID, xdb.ID) {
	return op.row.OrgID, op.row.ProjectID
}

func (op *activateIssuerOp) label() string {
	return op.row.Label
}

// preview shows the certificate the activation installs
func (op *activateIssuerOp) preview(ctx context.Context) (*pb.CeremonyPreview, error) {
	p, err := issuerCertificatePreview(ctx, op.activated)
	if err != nil {
		return nil, err
	}
	p.IssuerID = op.row.ID.String()
	p.IssuerLabel = op.row.Label
	p.KeyProvider = op.row.KeyProvider
	previewReplaced(p, op.replaces)
	return p, nil
}

// run sets the certificate of the Pending issuer and makes it Active
func (op *activateIssuerOp) run(ctx context.Context, tx db.AuthorityTx) (*operationResult, error) {
	s := op.s
	err := lockIssuerKeys(ctx, tx, op.activated, op.upstream)
	if err != nil {
		return nil, err
	}
	err = archiveReplaced(ctx, tx, op.replaces)
	if err != nil {
		return nil, err
	}
	res, err := tx.ActivateIssuer(ctx, op.activated)
	if err != nil {
		switch {
		case db.IsUniqueViolation(err, db.UniqueIssuerLabel):
			return nil, labelTaken(ctx, op.row.Label)
		case db.IsNotFound(err):
			return nil, preconditionFailed(ctx, "issuer is not pending")
		case issuerKeyTaken(err):
			return nil, httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists, issuerKeyTakenMsg)
		case errors.Is(err, db.ErrIssuerKeyConflict):
			return nil, httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists, issuerKeyUpstreamMsg)
		case errors.Is(err, db.ErrFormerUpstream):
			return nil, httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists, issuerKeyFormerMsg)
		}
		return nil, shared.CallError(ctx, err, "failed to activate issuer")
	}
	if op.replaces != nil {
		err = checkStored(ctx, tx, res)
		if err != nil {
			return nil, err
		}
	}
	upstream, err := registerUpstream(ctx, tx, op.upstream)
	if err != nil {
		return nil, err
	}
	err = checkNotRevoked(ctx, tx, op.activated)
	if err != nil {
		return nil, err
	}
	return s.issuerResult(ctx, res, func() {
		s.registry.InvalidateIssuer(res)
		s.upstreamRegistered(ctx, res, upstream)
		logger.ContextKV(ctx, xlog.NOTICE,
			"status", "issuer_activated",
			"issuer_id", res.ID.UnderscoreString(),
			"org_id", res.OrgID.UnderscoreString(),
			"issuer", res.Label,
			"skid", res.Skid)
		events.New(ctx, EventSource, pb.EventType_IssuerActivated, "Issuer activated").
			Org(res.OrgID).
			Project(res.ProjectID).
			Reference(res.ID).
			Description("issuer %q activated", res.Label).
			Emit(s.orgs)
		s.issuerReplaced(ctx, op.replaces, res)
	})
}

// updateIssuerOp is a checked UpdateIssuer request: the issuer and the
// change of its settings or of its lifecycle status
type updateIssuerOp struct {
	s      *Service
	row    *model.Issuer
	update *query.UpdateIssuerRequest
	// leaveKey destroys the issuer without asking the provider of its key
	leaveKey bool
	// removal removes the key of an issuer that is destroyed from its
	// provider; nil when the key is not removed
	removal core.KeyRemoval
	// keyNote is what the event says of a key that is not removed
	keyNote string
}

// prepareUpdateIssuer checks an UpdateIssuer request: the issuer is one of
// the scope the caller may change, the status follows its lifecycle and
// the settings are valid. The CA has to load an Active or Archived issuer with
// them; a Pending one signs nothing yet.
func (s *Service) prepareUpdateIssuer(ctx context.Context, req *privpb.UpdateIssuerRequest) (*updateIssuerOp, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	err := s.requireCA(ctx)
	if err != nil {
		return nil, err
	}
	if req.LeaveKey && req.Status != pb.IssuerStatus_Destroyed {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "LeaveKey is for the status Destroyed only")
	}
	if req.Config == nil && req.Status == pb.IssuerStatus_Unknown {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "nothing to update")
	}
	orgID, err := s.scope.Org(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	projectID, err := s.scope.RequestProject(ctx, orgID, req.ProjectID)
	if err != nil {
		return nil, err
	}
	row, err := s.scope.Issuer(ctx, orgID, projectID, req.ID, pb.CA_UpdateIssuer_FullMethodName)
	if err != nil {
		return nil, err
	}
	update := &query.UpdateIssuerRequest{
		ID:    row.ID.UInt64(),
		OrgID: orgID.UInt64(),
	}
	if req.Status != pb.IssuerStatus_Unknown {
		if issuerTransitions[row.Status] != req.Status {
			return nil, preconditionFailed(ctx, "issuer status %s cannot change to %s", row.Status.String(), req.Status.String())
		}
		update.Status = req.Status
		// of the requests that found this status, one changes it
		update.FromStatus = row.Status
	}
	if req.LeaveKey && !core.IsKeyURI(row.KeyID) {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "LeaveKey is for a key in a key provider: the issuer has a software key")
	}
	if req.Config != nil {
		// the settings of an upstream CA are answered to every org under
		// it (CIS), and it signs nothing here: the addresses of an issuer
		// and its profiles are not settings of such a row
		if row.Status == pb.IssuerStatus_External && !upstreamConfig(req.Config) {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, upstreamConfigMsg)
		}
		_, err := pbconv.IssuerConfigFromPb(row.Label, req.Config)
		if err != nil {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid config: %s", err.Error())
		}
		if err := core.CheckOCSPSigner(req.Config); err != nil {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid config: %s", err.Error())
		}
		// an address the issuer has stays, whatever the list of the
		// deployment: only a new one is checked
		current, err := row.GetConfig()
		if err != nil {
			// settings that do not parse keep no address
			current = nil
		}
		if err := s.checkIssuerURLs(ctx, req.Config, current); err != nil {
			return nil, err
		}
		j, err := model.MarshalJSONValue(req.Config)
		if err != nil {
			return nil, httperror.InvalidRequest("invalid config").WithCause(err).WithContext(ctx)
		}
		if isLoaded(cmp.Or(req.Status, row.Status)) {
			changed := *row
			changed.Config = j
			err = s.checkLoads(ctx, &changed)
			if err != nil {
				return nil, err
			}
		}
		update.Config = json.RawMessage(j)
	}
	return &updateIssuerOp{
		s:        s,
		row:      row,
		update:   update,
		leaveKey: req.LeaveKey,
	}, nil
}

// isLoaded reports whether the CA loads an issuer with the status: it signs
// certificates, or answers for the ones it signed
func isLoaded(status pb.IssuerStatus_Enum) bool {
	return status == pb.IssuerStatus_Active || status == pb.IssuerStatus_Archived
}

// upstreamConfig reports whether the settings are those an upstream CA
// has: how long before the next update its CRL is due, and nothing else
func upstreamConfig(cfg *pb.IssuerConfig) bool {
	return proto.Equal(cfg, &pb.IssuerConfig{
		CrlRenewal: cfg.GetCrlRenewal(),
	})
}

// destroys reports the change that is under the approval policy: the
// destruction of the key
func (op *updateIssuerOp) destroys() bool {
	return op.update.Status == pb.IssuerStatus_Destroyed
}

func (op *updateIssuerOp) scope() (xdb.ID, xdb.ID) {
	return op.row.OrgID, op.row.ProjectID
}

func (op *updateIssuerOp) label() string {
	return op.row.Label
}

// preview shows the certificate of the issuer the operation acts on
func (op *updateIssuerOp) preview(ctx context.Context) (*pb.CeremonyPreview, error) {
	p, err := issuerCertificatePreview(ctx, op.row)
	if err != nil {
		return nil, err
	}
	p.IssuerID = op.row.ID.String()
	p.IssuerLabel = op.row.Label
	p.KeyProvider = op.row.KeyProvider
	return p, nil
}

// beforeTx finds the provider of the key of an issuer that is destroyed
// (keyRemoval), unless the request leaves the key
func (op *updateIssuerOp) beforeTx(ctx context.Context) error {
	if !op.destroys() {
		return nil
	}
	if op.leaveKey {
		op.keyNote = fmt.Sprintf(keyNotAskedNote, op.row.KeyProvider)
		return nil
	}
	var err error
	op.removal, op.keyNote, err = op.s.keyRemoval(ctx, op.row)
	return err
}

// run changes the issuer. Destroyed removes its key from the provider before
// the status is committed (removeKey): a provider that fails fails the
// operation, which rolls the status back, so that no issuer is Destroyed
// while its provider still has a key that it was asked to remove. A request
// that leaves the key does not ask it.
func (op *updateIssuerOp) run(ctx context.Context, tx db.AuthorityTx) (*operationResult, error) {
	s := op.s
	updated, err := tx.UpdateIssuer(ctx, op.update)
	if err != nil {
		if db.IsNotFound(err) {
			if op.update.FromStatus != pb.IssuerStatus_Unknown {
				return nil, preconditionFailed(ctx, "the status of the issuer is no longer %s", op.update.FromStatus.String())
			}
			return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "issuer not found")
		}
		return nil, shared.CallError(ctx, err, "failed to update issuer")
	}
	if len(op.update.Config) > 0 && isLoaded(updated.Status) {
		err = checkStored(ctx, tx, updated)
		if err != nil {
			return nil, err
		}
	}
	keyNote := op.keyNote
	if op.removal != nil {
		// after the update, which found the row and holds it, and last: what
		// is left of the transaction is its commit
		keyNote, err = s.removeKey(ctx, op.row, op.removal)
		if err != nil {
			return nil, err
		}
	}
	return s.issuerResult(ctx, updated, func() {
		s.registry.InvalidateIssuer(updated)
		logger.ContextKV(ctx, xlog.NOTICE,
			"status", "issuer_updated",
			"issuer_id", updated.ID.UnderscoreString(),
			"org_id", updated.OrgID.UnderscoreString(),
			"issuer", updated.Label,
			"issuer_status", updated.Status.String(),
			"leave_key", op.leaveKey)
		events.New(ctx, EventSource, pb.EventType_IssuerUpdated, "Issuer updated").
			Org(updated.OrgID).
			Project(updated.ProjectID).
			Reference(updated.ID).
			Description("issuer %q updated: status %s%s", updated.Label, updated.Status.String(), keyNote).
			Emit(s.orgs)
	})
}

// signIssuerCertificateOp is a checked SignIssuerCertificate request: the
// signing issuer with its CA profile, and the request of the subordinate
type signIssuerCertificateOp struct {
	s *Service
	// row is the signing issuer
	row *model.Issuer
	// res is the signing issuer resolved with the CA profile
	res *core.Resolution
	// profile is the label of the CA profile, as the caller knows it
	profile string
	// certLabel is the label of the certificate record
	certLabel string
	sub       *core.SubordinateRequest
	// certificate is what the signing issuer would sign, built without a
	// signature when the request was checked (checkRequest), and request the
	// parsed request of the subordinate
	certificate *x509.Certificate
	request     *core.CertificateRequest
}

// prepareSignIssuerCertificate checks a SignIssuerCertificate request: the
// signing issuer is an Active one of the scope the caller may sign with,
// and the CA profile is bound to it. Last, it builds the certificate the
// signing issuer would sign for the request of the subordinate, without a
// signature, and validates its row and its event as the DB does
// (checkRequest): a request that the signature or the row refuses is
// refused here, where nothing is written and nothing is signed.
func (s *Service) prepareSignIssuerCertificate(ctx context.Context, req *privpb.SignIssuerCertificateRequest) (*signIssuerCertificateOp, error) {
	if req == nil || req.Request == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	if req.IssuerID == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing issuer ID")
	}
	if req.Profile == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing profile")
	}
	if len(req.Label) > model.MaxLenForName {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid label length")
	}
	err := s.requireCA(ctx)
	if err != nil {
		return nil, err
	}
	notAfter, err := parseTime(ctx, req.NotAfter, "NotAfter")
	if err != nil {
		return nil, err
	}

	orgID, err := s.scope.Org(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	projectID, err := s.scope.RequestProject(ctx, orgID, req.ProjectID)
	if err != nil {
		return nil, err
	}
	row, err := s.scope.Issuer(ctx, orgID, projectID, req.IssuerID, pb.CA_SignIssuerCertificate_FullMethodName)
	if err != nil {
		return nil, err
	}
	if row.Status != pb.IssuerStatus_Active {
		return nil, preconditionFailed(ctx, "issuer is not active")
	}
	// the profile is resolved in the scope of the signing issuer, which a
	// request that names no project does not give
	res, err := s.resolveIssuer(ctx, row, req.Profile)
	if err != nil {
		return nil, err
	}
	op := &signIssuerCertificateOp{
		s:         s,
		row:       row,
		res:       res,
		profile:   req.Profile,
		certLabel: req.Label,
		sub: &core.SubordinateRequest{
			Request:  req.Request,
			Sha256:   req.RequestSha256,
			NotAfter: notAfter,
		},
	}
	err = op.checkRequest(ctx)
	if err != nil {
		return nil, err
	}
	return op, nil
}

// record returns what the record of the certificate of the subordinate has
// besides the certificate: the scope of the signing issuer, the label of the
// CA profile and the label of the request
func (op *signIssuerCertificateOp) record() *core.CertificateRecord {
	return &core.CertificateRecord{
		OrgID:     op.row.OrgID,
		ProjectID: op.row.ProjectID,
		Profile:   op.profile,
		Label:     op.certLabel,
	}
}

// issued returns the issue event of the row of the certificate of the
// subordinate, for the request with the digest: the event that is recorded
// with the row, and the one that is checked before the signature
func (op *signIssuerCertificateOp) issued(ctx context.Context, m *model.Certificate, requestSha256 string) *model.Event {
	return events.New(ctx, EventSource, pb.EventType_CertificateIssued, "Issuer certificate issued").
		Org(m.OrgID).
		Project(m.ProjectID).
		Description("certificate of the subordinate CA %q issued by %q with profile %q for the request %s",
			m.Subject, op.res.Issuer.Label(), m.Profile, requestSha256).
		Model()
}

// checkRequest builds the certificate the signing issuer would sign for the
// request, without a signature and after the checks of the signature
// (core.PreviewSubordinate), and validates the row and the event that would
// be stored for it as the DB validates them (core.CertificateRecord.PreviewRow,
// checkIssued). They run the code that signs and that builds the row, so what
// the request causes and would refuse it after the signature refuses it
// here, with the same answer for a direct call and for a ceremony, at its
// creation and at its execution: a request that does not parse or is not
// signed by its key, another digest, a subject or a key that is the signing
// issuer's, a name or a key algorithm the CA profile refuses, and a subject
// or a label that the row does not hold (no subject, as when the profile
// does not take it from the request, too long, a NUL character). The
// certificate is kept for the preview of a ceremony and for the validity of
// the signature: run checks the request again and signs the validity of
// that check.
//
// It does not know what changes after it (the signing issuer, the profile)
// and what the database alone decides (a certificate that is registered
// already): run fails on those, the last one after the signature.
func (op *signIssuerCertificateOp) checkRequest(ctx context.Context) error {
	crt, cr, err := core.PreviewSubordinate(op.res, op.sub)
	if err != nil {
		return op.checkError(ctx, err)
	}
	row, err := op.record().PreviewRow(op.res.Issuer, crt)
	if err == nil {
		err = checkIssued(op.issued(ctx, row, cr.Sha256))
	}
	if err != nil {
		return op.checkError(ctx, err)
	}
	op.certificate, op.request = crt, cr
	return nil
}

// checkError counts and maps the refusal of a request before the signature
func (op *signIssuerCertificateOp) checkError(ctx context.Context, err error) error {
	metricskey.CAFailSignCert.IncrCounter(1, op.res.Issuer.Label(), op.profile, op.row.OrgID.String())
	return op.signError(ctx, err)
}

func (op *signIssuerCertificateOp) scope() (xdb.ID, xdb.ID) {
	return op.row.OrgID, op.row.ProjectID
}

func (op *signIssuerCertificateOp) label() string {
	return op.row.Label
}

// preview shows the certificate the signing issuer would sign for the
// request, which the checks of the request built without a signature
// (checkRequest)
func (op *signIssuerCertificateOp) preview(context.Context) (*pb.CeremonyPreview, error) {
	p := core.CertificatePreview(op.certificate)
	p.SignerID = op.row.ID.String()
	p.SignerLabel = op.row.Label
	p.Profile = op.profile
	p.RequestSha256 = op.request.Sha256
	return p, nil
}

// signError maps a failure to sign, or to preview, the certificate of a
// subordinate: an error the request causes is the client's
func (op *signIssuerCertificateOp) signError(ctx context.Context, err error) error {
	logger.ContextKV(ctx, xlog.WARNING,
		"reason", "sign_issuer_certificate",
		"issuer_id", op.row.ID.UnderscoreString(),
		"issuer", op.row.Label,
		"profile", op.profile,
		"err", err.Error())
	switch {
	case errors.Is(err, core.ErrRequestDigest):
		return httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument,
			"the SHA-256 of the request does not match: it is not the request the subordinate CA made")
	case isSignRequestError(err):
		return httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument,
			"failed to sign issuer certificate: %s", err.Error())
	}
	return signingError(ctx, err, "failed to sign issuer certificate")
}

// run signs the certificate of the subordinate and records it with its
// issue event, in one transaction, in the scope of the signing issuer. The
// request, its row and its event are checked without a signature once more
// (checkRequest), since the validity of a certificate is of the time it is
// built and the transaction may have waited: the signing issuer signs the
// validity of this check (core.SubordinateRequest.Pinned). What fails from
// the signature on is the key of the signing issuer or what the database
// alone knows.
func (op *signIssuerCertificateOp) run(ctx context.Context, tx db.AuthorityTx) (*operationResult, error) {
	row := op.row
	issuer := op.res.Issuer
	orgID := row.OrgID

	err := op.checkRequest(ctx)
	if err != nil {
		return nil, err
	}
	sub, err := core.SignSubordinate(ctx, op.res, op.sub.Pinned(op.certificate))
	if err != nil {
		metricskey.CAFailSignCert.IncrCounter(1, issuer.Label(), op.profile, orgID.String())
		return nil, op.signError(ctx, err)
	}

	mcert, err := op.record().Row(issuer, sub.Certificate, sub.Pem)
	if err != nil {
		return nil, op.signError(ctx, err)
	}
	registered, err := tx.RegisterCertificate(ctx, mcert, op.issued(ctx, mcert, sub.RequestSha256))
	if err != nil {
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "register_certificate",
			"issuer_id", row.ID.UnderscoreString(),
			"issuer", issuer.Label(),
			"sha256", mcert.Sha256,
			"err", err.Error())
		if db.IsUniqueViolation(err, db.UniqueCertificatePrefix) {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists, "certificate is already registered")
		}
		return nil, shared.CallError(ctx, err, "failed to register certificate")
	}

	return &operationResult{
		afterCommit: func() {
			metricskey.CACertIssued.IncrCounter(1, issuer.Label(), op.profile, orgID.String())
			logger.ContextKV(ctx, xlog.NOTICE,
				"status", "issuer_certificate_signed",
				"id", registered.ID.UnderscoreString(),
				"org_id", registered.OrgID.UnderscoreString(),
				"project_id", registered.ProjectID.UnderscoreString(),
				"issuer_id", row.ID.UnderscoreString(),
				"issuer", issuer.Label(),
				"profile", registered.Profile,
				"subject", registered.Subject,
				"sha256", registered.Sha256,
				"request_sha256", sub.RequestSha256,
			)
		},
		refID: registered.ID,
		issuerCertificate: &pb.IssuerCertificateResponse{
			Certificate:   registered.Pb(),
			Intermediates: sub.Intermediates,
			Root:          sub.Root,
			RequestSha256: sub.RequestSha256,
		},
	}, nil
}
