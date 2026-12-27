package backend

import (
	"cmp"
	"context"
	"encoding/json"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// executionLease is how long an execution holds a ceremony. A process that
// dies while it executes leaves the ceremony Approved, and after the lease
// it can be executed again.
const executionLease = 15 * time.Minute

// The fields every request of an operation names its scope with
const (
	orgIDField     = "OrgID"
	projectIDField = "ProjectID"
)

// ceremonyRunnable lists the statuses a ceremony is executed from
var ceremonyRunnable = []pb.CeremonyStatus_Enum{
	pb.CeremonyStatus_Approved,
	pb.CeremonyStatus_Failed,
}

// person is who moves a ceremony: a user, by the ID an approval is counted
// by, with the email for the record
type person struct {
	userID xdb.ID
	email  string
}

// principal returns the identity the person is counted by
func (p *person) principal() string {
	return model.UserPrincipal(p.userID)
}

// callerPerson returns the person of the call. A ceremony is moved by
// people: a service identity that forwards no user (the RA, a job) and an
// API key create, approve and execute nothing.
func callerPerson(ctx context.Context) (*person, error) {
	tctx := authctx.FromContext(ctx)
	userID := tctx.UserID()
	if userID.IsZero() || tctx.IsAPIKey() {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.PermissionDenied, "a ceremony is moved by a person: the caller has no user")
	}
	return &person{
		userID: userID,
		email:  tctx.Email(),
	}, nil
}

// CreateCeremony checks an operation on an authority without running it,
// freezes its request and asks for the approvals the policy of its scope
// requires (Documentation/design/authorities.md section 5.2). The request
// is stored as the bytes of its encoding, and its digest is the SHA-256 of
// those bytes: what is approved is what ExecuteCeremony runs. The scope of
// a ceremony is the one of the issuer its operation makes, acts on or signs
// with, whatever project the request named. The caller is the first
// approver: with a policy of one approval the ceremony is Approved at
// once. No key is made and nothing is signed.
func (s *Service) CreateCeremony(ctx context.Context, req *privpb.CreateCeremonyRequest) (*pb.Ceremony, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	err := s.requireCA(ctx)
	if err != nil {
		return nil, err
	}
	label := strings.TrimSpace(req.Label)
	if len(label) > model.MaxLenForLabel {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid label length")
	}
	if len(req.Description) > model.MaxLenForDescription {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid description length")
	}
	who, err := callerPerson(ctx)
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
	typ, frozen, err := ceremonyRequest(ctx, req, orgID, projectID)
	if err != nil {
		return nil, err
	}
	op, err := s.prepareOperation(ctx, frozen)
	if err != nil {
		return nil, err
	}
	preview, err := op.preview(ctx)
	if err != nil {
		return nil, err
	}
	opOrgID, opProjectID := op.scope()
	policy, err := operationPolicy(ctx, s.db, op)
	if err != nil {
		return nil, err
	}
	data, err := bindRequest(typ, frozen, op)
	if err != nil {
		return nil, httperror.WrapWithCtx(ctx, err, "unable to encode the request")
	}

	status := pb.CeremonyStatus_Pending
	if policy.Approvals <= 1 {
		status = pb.CeremonyStatus_Approved
	}
	if label == "" {
		label = op.label()
	}
	m := &model.Ceremony{
		OrgID:       opOrgID,
		ProjectID:   opProjectID,
		Type:        typ,
		Status:      status,
		Label:       label,
		Description: req.Description,
		Request:     data,
		Digest:      model.CeremonyDigest(data),
		Required:    policy.Approvals,
		RequestedBy: who.userID,
		Requester:   who.email,
		ExpiresAt:   xdb.UTC(time.Now().Add(policy.TTL())),
	}
	err = m.SetPreview(preview)
	if err != nil {
		return nil, httperror.WrapWithCtx(ctx, err, "unable to encode the preview")
	}
	row, err := s.db.RegisterCeremony(ctx, m, &model.CeremonyApproval{
		Principal: who.principal(),
		Email:     who.email,
		Decision:  pb.ApprovalDecision_Approved,
	})
	if err != nil {
		return nil, httperror.WrapWithCtx(ctx, err, "failed to create ceremony")
	}
	logger.ContextKV(ctx, xlog.NOTICE,
		"status", "ceremony_created",
		"ceremony_id", row.ID.UnderscoreString(),
		"org_id", row.OrgID.UnderscoreString(),
		"project_id", row.ProjectID.UnderscoreString(),
		"type", row.Type.String(),
		"ceremony_status", row.Status.String(),
		"digest", row.Digest,
		"required", row.Required)
	events.New(ctx, EventSource, pb.EventType_CeremonyCreated, "Ceremony created").
		Org(row.OrgID).
		Project(row.ProjectID).
		Reference(row.ID).
		Description("ceremony %q of type %s created with the request %s: %d approvals required",
			row.Label, row.Type.String(), row.Digest, row.Required).
		Emit(s.orgs)
	return s.ceremonyPb(ctx, row)
}

// ceremonyRequest returns the type of the ceremony a request asks for and
// a copy of its operation with the scope of the ceremony: exactly one
// operation is set. The org of the operation is always the org of the
// ceremony, never a value its caller encoded, and an operation that names
// a project names the one of the ceremony.
func ceremonyRequest(ctx context.Context, req *privpb.CreateCeremonyRequest, orgID, projectID xdb.ID) (pb.CeremonyType_Enum, proto.Message, error) {
	typ := pb.CeremonyType_Unknown
	var operations int
	var msg proto.Message
	if req.IssuerKey != nil {
		typ, msg = pb.CeremonyType_IssuerKey, req.IssuerKey
		operations++
	}
	if req.IssuerCertificate != nil {
		typ, msg = pb.CeremonyType_IssuerCertificate, req.IssuerCertificate
		operations++
	}
	if req.IssuerActivation != nil {
		typ, msg = pb.CeremonyType_IssuerActivation, req.IssuerActivation
		operations++
	}
	if req.IssuerImport != nil {
		if req.IssuerImport.KeyPem != "" {
			return typ, nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument,
				"a ceremony takes no private key: the key is imported by its URI in a key provider")
		}
		typ, msg = pb.CeremonyType_IssuerImport, req.IssuerImport
		operations++
	}
	if req.IssuerDestruction != nil {
		if req.IssuerDestruction.Status != pb.IssuerStatus_Destroyed || req.IssuerDestruction.Config != nil {
			return typ, nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument,
				"a destruction sets the status Destroyed and nothing else")
		}
		typ, msg = pb.CeremonyType_IssuerDestruction, req.IssuerDestruction
		operations++
	}
	if req.PolicyChange != nil {
		typ, msg = pb.CeremonyType_PolicyChange, req.PolicyChange
		operations++
	}
	if operations != 1 {
		return pb.CeremonyType_Unknown, nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "one operation is required")
	}

	frozen := proto.Clone(msg)
	m := frozen.ProtoReflect()
	fields := m.Descriptor().Fields()
	orgField, projectField := fields.ByName(orgIDField), fields.ByName(projectIDField)
	if orgField == nil || projectField == nil {
		return typ, nil, httperror.WrapWithCtx(ctx,
			errors.Errorf("%s names no scope", m.Descriptor().FullName()), "invalid operation")
	}
	project := projectID.String()
	if named := m.Get(projectField).String(); named != "" && named != project {
		return typ, nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "the operation names another project than the ceremony")
	}
	m.Set(orgField, protoreflect.ValueOfString(orgID.String()))
	m.Set(projectField, protoreflect.ValueOfString(project))
	// what a caller encoded past the fields of the request is not frozen
	m.SetUnknown(nil)
	return typ, frozen, nil
}

// operationRequest returns an empty request of the operation of a ceremony
// type, to decode a frozen request into
func operationRequest(typ pb.CeremonyType_Enum) proto.Message {
	switch typ {
	case pb.CeremonyType_IssuerKey:
		return new(privpb.RegisterIssuerRequest)
	case pb.CeremonyType_IssuerCertificate:
		return new(privpb.SignIssuerCertificateRequest)
	case pb.CeremonyType_IssuerActivation:
		return new(privpb.ActivateIssuerRequest)
	case pb.CeremonyType_IssuerImport:
		return new(privpb.ImportIssuerRequest)
	case pb.CeremonyType_IssuerDestruction:
		return new(privpb.UpdateIssuerRequest)
	case pb.CeremonyType_PolicyChange:
		return new(privpb.SetPolicyRequest)
	default:
		return nil
	}
}

// frozenRequest decodes the stored request of a ceremony, after verifying
// that it is the one its digest names
func frozenRequest(row *model.Ceremony) (proto.Message, error) {
	if model.CeremonyDigest(row.Request) != row.Digest {
		return nil, errors.New("the stored request does not have the digest of the ceremony")
	}
	msg := operationRequest(row.Type)
	if msg == nil {
		return nil, errors.Errorf("unsupported ceremony type: %s", row.Type.String())
	}
	data := splitRequest(row.Request)
	err := proto.Unmarshal(data, msg)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to decode the stored request")
	}
	return msg, nil
}

// asOperation returns a prepared operation, or the error alone
func asOperation[T operation](op T, err error) (operation, error) {
	if err != nil {
		return nil, err
	}
	return op, nil
}

// prepareOperation checks the request of an operation as its direct call
// does, as the caller of the moment
func (s *Service) prepareOperation(ctx context.Context, msg proto.Message) (operation, error) {
	switch req := msg.(type) {
	case *privpb.RegisterIssuerRequest:
		return asOperation(s.prepareRegisterIssuer(ctx, req))
	case *privpb.SignIssuerCertificateRequest:
		return asOperation(s.prepareSignIssuerCertificate(ctx, req))
	case *privpb.ActivateIssuerRequest:
		return asOperation(s.prepareActivateIssuer(ctx, req))
	case *privpb.ImportIssuerRequest:
		return asOperation(s.prepareImportIssuer(ctx, req))
	case *privpb.UpdateIssuerRequest:
		return asOperation(s.prepareUpdateIssuer(ctx, req))
	case *privpb.SetPolicyRequest:
		return asOperation(s.prepareSetPolicy(ctx, req))
	default:
		return nil, httperror.WrapWithCtx(ctx, errors.Errorf("unsupported operation: %T", msg), "invalid operation")
	}
}

// ApproveCeremony records the approval of the caller for the request under
// the digest the caller was shown, which must be the stored one. A person
// counts once, the one who asked included. The approval that reaches the
// number the ceremony requires makes it Approved.
func (s *Service) ApproveCeremony(ctx context.Context, req *privpb.ApproveCeremonyRequest) (*pb.Ceremony, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	if req.Digest == "" {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing digest")
	}
	return s.decide(ctx, &decision{
		orgID:     req.OrgID,
		projectID: req.ProjectID,
		id:        req.ID,
		digest:    req.Digest,
		comment:   req.Comment,
		decision:  pb.ApprovalDecision_Approved,
		method:    pb.CA_ApproveCeremony_FullMethodName,
	})
}

// RejectCeremony records the refusal of the caller and ends a Pending
// ceremony: it is Rejected, whatever approvals it had.
func (s *Service) RejectCeremony(ctx context.Context, req *privpb.RejectCeremonyRequest) (*pb.Ceremony, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	return s.decide(ctx, &decision{
		orgID:     req.OrgID,
		projectID: req.ProjectID,
		id:        req.ID,
		comment:   req.Comment,
		decision:  pb.ApprovalDecision_Rejected,
		method:    pb.CA_RejectCeremony_FullMethodName,
	})
}

// decision is what a person decides about a ceremony
type decision struct {
	orgID     string
	projectID string
	id        string
	// digest the person was shown; a refusal names none
	digest   string
	comment  string
	decision pb.ApprovalDecision_Enum
	// method whose roles the person needs at the scope of the ceremony
	method string
}

// decide records a decision about a Pending ceremony
func (s *Service) decide(ctx context.Context, d *decision) (*pb.Ceremony, error) {
	if len(d.comment) > model.MaxLenForDescription {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "invalid comment length")
	}
	who, err := callerPerson(ctx)
	if err != nil {
		return nil, err
	}
	row, err := s.ceremony(ctx, d.orgID, d.projectID, d.id, d.method)
	if err != nil {
		return nil, err
	}
	status := row.StatusAt(time.Now())
	if status != pb.CeremonyStatus_Pending {
		return nil, preconditionFailed(ctx, "the ceremony is %s: it takes no decision", status.String())
	}
	if d.decision == pb.ApprovalDecision_Approved && model.NormalizeDigest(d.digest) != row.Digest {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument,
			"the digest is not the digest of the request of the ceremony: it is not what is stored that is approved")
	}
	if d.decision == pb.ApprovalDecision_Approved && row.Type == pb.CeremonyType_IssuerKey && !row.ProjectID.IsZero() {
		frozen, err := frozenRequest(row)
		if err != nil {
			return nil, httperror.WrapWithCtx(ctx, err, "invalid ceremony request")
		}
		if parentID := frozen.(*privpb.RegisterIssuerRequest).ParentID; parentID != "" {
			if _, err = s.parentRow(ctx, row.OrgID, row.ProjectID, parentID, d.method); err != nil {
				return nil, err
			}
		}
	}
	updated, err := s.db.DecideCeremony(ctx, &model.CeremonyApproval{
		CeremonyID: row.ID,
		OrgID:      row.OrgID,
		Principal:  who.principal(),
		Email:      who.email,
		Decision:   d.decision,
		Comment:    d.comment,
		Digest:     row.Digest,
	})
	if err != nil {
		switch {
		case db.IsUniqueViolation(err, db.UniqueCeremonyApproval):
			return nil, httperror.NewGrpcFromCtx(ctx, codes.AlreadyExists, "the caller has already decided about the ceremony: a person counts once")
		case errors.Is(err, db.ErrCeremonyState):
			return nil, preconditionFailed(ctx, "the ceremony is no longer pending")
		}
		return nil, httperror.WrapWithCtx(ctx, err, "failed to record the decision")
	}

	evtType, title, logStatus := pb.EventType_CeremonyApproved, "Ceremony approved", "ceremony_approved"
	if d.decision == pb.ApprovalDecision_Rejected {
		evtType, title, logStatus = pb.EventType_CeremonyRejected, "Ceremony rejected", "ceremony_rejected"
	}
	logger.ContextKV(ctx, xlog.NOTICE,
		"status", logStatus,
		"ceremony_id", updated.ID.UnderscoreString(),
		"org_id", updated.OrgID.UnderscoreString(),
		"project_id", updated.ProjectID.UnderscoreString(),
		"type", updated.Type.String(),
		"ceremony_status", updated.Status.String(),
		"digest", updated.Digest)
	events.New(ctx, EventSource, evtType, title).
		Org(updated.OrgID).
		Project(updated.ProjectID).
		Reference(updated.ID).
		Description("ceremony %q with the request %s: %s, the ceremony is %s",
			updated.Label, updated.Digest, d.decision.String(), updated.Status.String()).
		Emit(s.orgs)
	return s.ceremonyPb(ctx, updated)
}

// CancelCeremony withdraws a ceremony that still waits: Pending, Approved
// or Failed. A ceremony that is being executed is not canceled.
func (s *Service) CancelCeremony(ctx context.Context, req *privpb.CancelCeremonyRequest) (*pb.Ceremony, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	_, err := callerPerson(ctx)
	if err != nil {
		return nil, err
	}
	row, err := s.ceremony(ctx, req.OrgID, req.ProjectID, req.ID, pb.CA_CancelCeremony_FullMethodName)
	if err != nil {
		return nil, err
	}
	if status := row.StatusAt(time.Now()); !row.Waits() || status == pb.CeremonyStatus_Expired {
		return nil, preconditionFailed(ctx, "the ceremony is %s: it is not canceled", status.String())
	}
	updated, err := s.db.UpdateCeremonyStatus(ctx, &query.UpdateCeremonyStatusRequest{
		ID:     row.ID.UInt64(),
		OrgID:  row.OrgID.UInt64(),
		From:   model.CeremonyWaits(),
		Status: pb.CeremonyStatus_Canceled,
	})
	if err != nil {
		if errors.Is(err, db.ErrCeremonyState) {
			return nil, preconditionFailed(ctx, "the ceremony is being executed, or no longer waits")
		}
		return nil, httperror.WrapWithCtx(ctx, err, "failed to cancel ceremony")
	}
	logger.ContextKV(ctx, xlog.NOTICE,
		"status", "ceremony_canceled",
		"ceremony_id", updated.ID.UnderscoreString(),
		"org_id", updated.OrgID.UnderscoreString(),
		"project_id", updated.ProjectID.UnderscoreString(),
		"type", updated.Type.String())
	events.New(ctx, EventSource, pb.EventType_CeremonyCanceled, "Ceremony canceled").
		Org(updated.OrgID).
		Project(updated.ProjectID).
		Reference(updated.ID).
		Description("ceremony %q with the request %s canceled", updated.Label, updated.Digest).
		Emit(s.orgs)
	return s.ceremonyPb(ctx, updated)
}

// ExecuteCeremony returns the recorded certificate on a retry of a completed
// signing step. Otherwise it runs the frozen request of an Approved ceremony, or of
// one whose execution failed, and returns what it made. The request is the
// stored one, verified against its digest, and it is checked again as the
// direct call checks it, as the caller: a ceremony runs nothing its
// executor may not ask for, and nothing the state no longer allows. Of the
// calls that execute a ceremony at once, one runs. The approvals must also
// satisfy the policy of the scope at this moment: a ceremony approved under
// a policy that was since raised is created again. A request the checks
// refuse changes nothing; an operation that fails once it runs leaves the
// ceremony Failed with the error, and with its approvals.
func (s *Service) ExecuteCeremony(ctx context.Context, req *privpb.ExecuteCeremonyRequest) (*pb.ExecuteCeremonyResponse, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	err := s.requireCA(ctx)
	if err != nil {
		return nil, err
	}
	who, err := callerPerson(ctx)
	if err != nil {
		return nil, err
	}
	row, err := s.ceremony(ctx, req.OrgID, req.ProjectID, req.ID, pb.CA_ExecuteCeremony_FullMethodName)
	if err != nil {
		return nil, err
	}
	status := row.StatusAt(time.Now())
	if status == pb.CeremonyStatus_Executed && row.Type == pb.CeremonyType_IssuerCertificate {
		return s.signedResult(ctx, row)
	}
	switch status {
	case pb.CeremonyStatus_Approved, pb.CeremonyStatus_Failed:
	case pb.CeremonyStatus_Pending:
		return nil, preconditionFailed(ctx, "the ceremony is Pending: %d approvals are required", row.Required)
	default:
		return nil, preconditionFailed(ctx, "the ceremony is %s: it is not executed", status.String())
	}
	frozen, err := frozenRequest(row)
	if err != nil {
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "frozen_request",
			"ceremony_id", row.ID.UnderscoreString(),
			"err", err.Error())
		return nil, httperror.WrapWithCtx(ctx, err, "invalid ceremony request")
	}
	// the approvals are counted from their rows, not taken from the status
	approvals, err := s.approvals(ctx, row.OrgID, row.ID.UInt64())
	if err != nil {
		return nil, err
	}
	approved := approvals.Approved()
	if approved < row.Required {
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "approvals",
			"ceremony_id", row.ID.UnderscoreString(),
			"approved", approved,
			"required", row.Required)
		return nil, preconditionFailed(ctx, "the ceremony has %d of the %d approvals it requires", approved, row.Required)
	}
	// the checks of the direct call, as the caller: what they refuse is not
	// a failure of the ceremony, which stays as it is for one who may run it
	// and for a state that allows it
	op, err := s.prepareOperation(ctx, frozen)
	if err != nil {
		return nil, err
	}

	if err = checkPolicy(ctx, s.db, op, approved); err != nil {
		return nil, err
	}
	bound, err := bindRequest(row.Type, frozen, op)
	if err != nil {
		return nil, httperror.WrapWithCtx(ctx, err, "unable to verify ceremony inputs")
	}
	if model.CeremonyDigest(bound) != row.Digest {
		return nil, preconditionFailed(ctx, "the ceremony inputs changed, create a new ceremony")
	}

	claimed, err := s.db.ClaimCeremony(ctx, &query.ClaimCeremonyRequest{
		ID:    row.ID.UInt64(),
		OrgID: row.OrgID.UInt64(),
		From:  ceremonyRunnable,
		Lease: executionLease,
	})
	if err != nil {
		if errors.Is(err, db.ErrCeremonyState) {
			return nil, preconditionFailed(ctx, "the ceremony is being executed, or is no longer approved")
		}
		return nil, httperror.WrapWithCtx(ctx, err, "failed to execute ceremony")
	}

	res, done, err := s.runOperation(ctx, op, claimed, approved, who.email)
	if err != nil {
		s.ceremonyFailed(ctx, claimed, who, err)
		return nil, err
	}
	logger.ContextKV(ctx, xlog.NOTICE,
		"status", "ceremony_executed",
		"ceremony_id", done.ID.UnderscoreString(),
		"org_id", done.OrgID.UnderscoreString(),
		"project_id", done.ProjectID.UnderscoreString(),
		"type", done.Type.String(),
		"digest", done.Digest,
		"ref_id", done.RefID.UnderscoreString())
	events.New(ctx, EventSource, pb.EventType_CeremonyExecuted, "Ceremony executed").
		Org(done.OrgID).
		Project(done.ProjectID).
		Reference(done.ID).
		Description("ceremony %q with the request %s executed", done.Label, done.Digest).
		Emit(s.orgs)

	// the operation is committed: the answer reads nothing more, and the
	// decisions about an approved ceremony do not change
	ceremony, err := ceremonyRecord(ctx, done, approvals)
	if err != nil {
		return nil, err
	}
	return &pb.ExecuteCeremonyResponse{
		Ceremony:          ceremony,
		Issuer:            res.issuer,
		IssuerCertificate: res.issuerCertificate,
		Policy:            res.policy,
	}, nil
}

// ceremonyFailed records the failure of the execution of a claimed
// ceremony with the message its caller gets, and releases the lease. A
// message that is longer than its column is cut on a character
// (model.CutText): the database refuses a text that ends in a part of one.
// It outlives the request, whose deadline may have ended the execution: the
// ceremony would otherwise stay locked until the lease lapses.
func (s *Service) ceremonyFailed(ctx context.Context, claimed *model.Ceremony, who *person, cause error) {
	ctx, cancel := detached(ctx)
	defer cancel()
	msg := model.CutText(httperror.GRPCMessage(cause), model.MaxLenForDescription)
	failed, err := s.db.CompleteCeremony(ctx, &query.CompleteCeremonyRequest{
		ID:          claimed.ID.UInt64(),
		OrgID:       claimed.OrgID.UInt64(),
		Status:      pb.CeremonyStatus_Failed,
		Error:       msg,
		ExecutedBy:  who.email,
		LockedUntil: claimed.LockedUntil,
	})
	if err != nil {
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "complete_ceremony",
			"ceremony_id", claimed.ID.UnderscoreString(),
			"err", err.Error())
		return
	}
	logger.ContextKV(ctx, xlog.WARNING,
		"status", "ceremony_failed",
		"ceremony_id", failed.ID.UnderscoreString(),
		"org_id", failed.OrgID.UnderscoreString(),
		"project_id", failed.ProjectID.UnderscoreString(),
		"type", failed.Type.String(),
		"err", msg)
	events.New(ctx, EventSource, pb.EventType_CeremonyExecuted, "Ceremony failed").
		Org(failed.OrgID).
		Project(failed.ProjectID).
		Reference(failed.ID).
		Description("the execution of ceremony %q with the request %s failed: %s", failed.Label, failed.Digest, msg).
		Emit(s.orgs)
}

// GetCeremony returns a ceremony of the org with its frozen request, its
// preview and its approvals: its record
func (s *Service) GetCeremony(ctx context.Context, req *privpb.GetCeremonyRequest) (*pb.Ceremony, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	row, err := s.ceremony(ctx, req.OrgID, req.ProjectID, req.ID, pb.CA_GetCeremony_FullMethodName)
	if err != nil {
		return nil, err
	}
	return s.ceremonyPb(ctx, row)
}

// ListCeremonies returns the ceremonies in scope, newest first, with
// their approvals and without their requests; a project limits the result
// to its own. Without a project, a member with project grants only lists
// the org-wide ceremonies and those of its projects.
func (s *Service) ListCeremonies(ctx context.Context, req *privpb.ListCeremoniesRequest) (*pb.CeremoniesResponse, error) {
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
	q := &query.ListCeremoniesRequest{
		AllOrgs:   orgID.IsZero(),
		OrgID:     orgID.UInt64(),
		ProjectID: projectID.UInt64(),
		Status:    req.Status,
		Type:      req.Type,
		Limit:     query.Limit(req.Limit),
		Cursor:    cursor,
	}
	if projectID.IsZero() {
		q.ProjectIDs, err = s.scope.ListProjects(ctx, orgID)
		if err != nil {
			return nil, err
		}
	}
	res, err := s.db.ListCeremonies(ctx, q)
	if err != nil {
		return nil, httperror.WrapWithCtx(ctx, err, "failed to list ceremonies")
	}
	// the decisions of the page are read at once
	approvals, err := s.db.GetCeremonyApprovals(ctx, &query.GetCeremonyApprovalsRequest{
		OrgID:       q.OrgID,
		AllOrgs:     q.AllOrgs,
		CeremonyIDs: res.Rows.IDs(),
	})
	if err != nil {
		return nil, httperror.WrapWithCtx(ctx, err, "unable to read the approvals")
	}
	byCeremony := approvals.ByCeremony()
	now := time.Now()
	list := &pb.CeremoniesResponse{
		Ceremonies: make([]*pb.Ceremony, len(res.Rows)),
		NextPage:   res.NextPage(),
	}
	for i, row := range res.Rows {
		c, err := row.Pb(now)
		if err != nil {
			return nil, httperror.WrapWithCtx(ctx, err, "invalid ceremony")
		}
		c.Approvals = byCeremony[row.ID.UInt64()]
		list.Ceremonies[i] = c
	}
	return list, nil
}

// ceremony returns the ceremony with the ID when it belongs to the org
// and, when the request names a project, to that project, and the caller
// may call the method at the scope of the ceremony (RowAccess); a ceremony
// of another org, of another project or of a project the caller cannot
// read is reported as not found
func (s *Service) ceremony(ctx context.Context, reqOrgID, reqProjectID, idVal, method string) (*model.Ceremony, error) {
	orgID, err := s.scope.Org(ctx, reqOrgID)
	if err != nil {
		return nil, err
	}
	projectID, err := s.scope.RequestProject(ctx, orgID, reqProjectID)
	if err != nil {
		return nil, err
	}
	id, err := parseID(ctx, idVal, "ceremony ID")
	if err != nil {
		return nil, err
	}
	row, err := s.db.GetCeremony(ctx, id.UInt64())
	if err != nil {
		if xdb.IsNotFoundError(err) {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "ceremony not found")
		}
		return nil, httperror.WrapWithCtx(ctx, err, "unable to find ceremony")
	}
	if row.OrgID.UInt64() != orgID.UInt64() || !inProject(row.ProjectID, projectID) {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.NotFound, "ceremony not found")
	}
	err = s.scope.RowAccess(ctx, orgID, row.ProjectID, method, "ceremony")
	if err != nil {
		return nil, err
	}
	return row, nil
}

// approvals returns the decisions about ceremonies of the org, oldest
// first
func (s *Service) approvals(ctx context.Context, orgID xdb.ID, ids ...uint64) (model.CeremonyApprovalSlice, error) {
	list, err := s.db.GetCeremonyApprovals(ctx, &query.GetCeremonyApprovalsRequest{
		OrgID:       orgID.UInt64(),
		CeremonyIDs: ids,
	})
	if err != nil {
		return nil, httperror.WrapWithCtx(ctx, err, "unable to read the approvals")
	}
	return list, nil
}

// ceremonyPb returns the record of a ceremony: the row with its status at
// this time, its approvals and its frozen request as JSON
func (s *Service) ceremonyPb(ctx context.Context, row *model.Ceremony) (*pb.Ceremony, error) {
	approvals, err := s.approvals(ctx, row.OrgID, row.ID.UInt64())
	if err != nil {
		return nil, err
	}
	return ceremonyRecord(ctx, row, approvals)
}

// ceremonyRecord returns the record of a ceremony from its row and its
// approvals
func ceremonyRecord(ctx context.Context, row *model.Ceremony, approvals model.CeremonyApprovalSlice) (*pb.Ceremony, error) {
	res, err := row.Pb(time.Now())
	if err != nil {
		return nil, httperror.WrapWithCtx(ctx, err, "invalid ceremony")
	}
	res.Approvals = make([]*pb.CeremonyApproval, len(approvals))
	for i, a := range approvals {
		res.Approvals[i] = a.Pb()
	}
	frozen, err := frozenRequest(row)
	if err != nil {
		return nil, httperror.WrapWithCtx(ctx, err, "invalid ceremony request")
	}
	text, err := json.Marshal(frozen)
	if err != nil {
		return nil, httperror.WrapWithCtx(ctx, err, "unable to encode the request")
	}
	res.Request = string(text)
	return res, nil
}

// signedResult recovers the files of a completed signing step after a
// lost response. Use the certificate record and public issuer chain only.
// The key and signing profile may no longer be available.
func (s *Service) signedResult(ctx context.Context, row *model.Ceremony) (*pb.ExecuteCeremonyResponse, error) {
	c, err := s.ceremonyPb(ctx, row)
	if err != nil {
		return nil, err
	}
	cert, err := s.findCertificate(ctx, row.OrgID, &certificateSelector{
		id:        c.RefID,
		projectID: row.ProjectID,
	}, pb.CA_GetCertificate_FullMethodName)
	if err != nil {
		return nil, err
	}
	signer, err := s.scope.Issuer(ctx, row.OrgID, row.ProjectID, c.GetPreview().GetSignerID(), pb.CA_SignIssuerCertificate_FullMethodName)
	if err != nil {
		return nil, err
	}
	if cert.Ikid != signer.Skid || cert.ProjectID.UInt64() != row.ProjectID.UInt64() || signer.ProjectID.UInt64() != row.ProjectID.UInt64() {
		return nil, preconditionFailed(ctx, "the recorded certificate does not match the signing issuer")
	}
	signed := &pb.IssuerCertificateResponse{
		Certificate:   cert.Pb(),
		RequestSha256: c.Preview.RequestSha256,
		Root:          cmp.Or(signer.RootPem, signer.Pem),
	}
	if signer.Type != pb.AuthorityType_Root {
		signed.Intermediates = cert.IssuersPem
	}
	return &pb.ExecuteCeremonyResponse{
		Ceremony:          c,
		IssuerCertificate: signed,
	}, nil
}
