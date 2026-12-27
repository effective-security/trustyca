package backend

import (
	"context"
	"slices"
	"sync"
	"time"

	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"google.golang.org/grpc/codes"
)

// policyLabel names a policy change in a list of ceremonies
const policyLabel = "approval policy"

// approverRoles returns the roles whose members approve a ceremony: those
// that ApproveCeremony allows, by the role itself or by one that assumes it
var approverRoles = sync.OnceValue(func() []pb.Role_Enum {
	var allowed []string
	if rule := pb.GetMethodInfo(pb.CA_ApproveCeremony_FullMethodName); rule != nil {
		allowed = rule.AllowedRoles
	}
	var roles []pb.Role_Enum
	for role := range authctx.CanAssumeRoles {
		if authctx.CanAssumeRole(role, allowed) {
			roles = append(roles, role)
		}
	}
	slices.Sort(roles)
	return roles
})

// GetPolicy returns the approval policy that applies to a scope of the org:
// the policy of the project when it has one, else the policy of the org,
// else the default of one approval, which has no time of update. The
// ProjectID of the answer says which of them it is.
func (s *Service) GetPolicy(ctx context.Context, req *privpb.GetPolicyRequest) (*pb.ApprovalPolicy, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	orgID, err := s.scope.Org(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	projectID, err := s.scope.Project(ctx, orgID, req.ProjectID)
	if err != nil {
		return nil, err
	}
	policy, err := readPolicy(ctx, s.db, orgID, projectID)
	if err != nil {
		return nil, err
	}
	return policy.Pb(), nil
}

// SetPolicy sets the approval policy of the org, or of a project
// (Documentation/design/authorities.md section 5.1). It is itself under
// the policy that applies to the scope: where that one asks for two or
// more approvals the call is refused and the change is the operation of a
// ceremony, so that one person cannot lower the number and then act alone.
func (s *Service) SetPolicy(ctx context.Context, req *privpb.SetPolicyRequest) (*pb.ApprovalPolicy, error) {
	op, err := s.prepareSetPolicy(ctx, req)
	if err != nil {
		return nil, err
	}
	res, err := s.direct(ctx, op)
	if err != nil {
		return nil, err
	}
	return res.policy, nil
}

// readPolicy returns the approval policy that applies to a scope: the one of
// the project, else the one of the org, else the default
func readPolicy(ctx context.Context, store db.AuthorityTx, orgID, projectID xdb.ID) (*model.CaPolicy, error) {
	policy, err := store.GetPolicy(ctx, orgID.UInt64(), projectID.UInt64())
	if err != nil {
		if xdb.IsNotFoundError(err) {
			return model.DefaultPolicy(orgID), nil
		}
		return nil, shared.CallError(ctx, err, "unable to read the approval policy")
	}
	return policy, nil
}

// operationPolicy combines the two scopes of a one-call registration.
// An inherited org policy already covers both the parent and the child.
func operationPolicy(ctx context.Context, store db.AuthorityTx, op operation) (*model.CaPolicy, error) {
	orgID, projectID := op.scope()
	policy, err := readPolicy(ctx, store, orgID, projectID)
	if err != nil {
		return nil, err
	}
	reg, ok := op.(*registerIssuerOp)
	if !ok || reg.parent == nil || reg.parent.Row.ProjectID.UInt64() == projectID.UInt64() || policy.ProjectID.IsZero() {
		return policy, nil
	}
	parent, err := readPolicy(ctx, store, orgID, reg.parent.Row.ProjectID)
	if err != nil {
		return nil, err
	}
	combined := *policy
	combined.Approvals = max(policy.Approvals, parent.Approvals)
	combined.CeremonyTTL = min(policy.CeremonyTTL, parent.CeremonyTTL)
	return &combined, nil
}

func checkPolicy(ctx context.Context, store db.AuthorityTx, op operation, approved uint32) error {
	policy, err := operationPolicy(ctx, store, op)
	if err != nil {
		return err
	}
	if approved == 0 {
		if policy.Approvals > 1 {
			return preconditionFailed(ctx, "a ceremony with %d approvals is required", policy.Approvals)
		}
	} else if approved < policy.Approvals {
		return preconditionFailed(ctx, "the policy of the scope now asks for %d approvals and the ceremony has %d: cancel it and create it again", policy.Approvals, approved)
	}
	if change, ok := op.(*setPolicyOp); ok {
		before := change.current
		if before.ID.UInt64() != policy.ID.UInt64() ||
			before.Approvals != policy.Approvals ||
			before.CeremonyTTL != policy.CeremonyTTL ||
			!before.UpdatedAt.UTC().Equal(policy.UpdatedAt.UTC()) {
			return preconditionFailed(ctx, "the approval policy changed, review it again")
		}
	}
	return nil
}

// setPolicyOp is a checked SetPolicy request: the policy to store
type setPolicyOp struct {
	s       *Service
	policy  *model.CaPolicy
	current *model.CaPolicy
}

// prepareSetPolicy checks a SetPolicy request: the caller is an Owner at
// the scope, also when the request comes in a ceremony, whose own methods
// ask for less; the time to wait is within its bounds; and the scope has
// the members to give the approvals, so that an org cannot lock itself out
func (s *Service) prepareSetPolicy(ctx context.Context, req *privpb.SetPolicyRequest) (*setPolicyOp, error) {
	if req == nil {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing request")
	}
	err := s.requireCA(ctx)
	if err != nil {
		return nil, err
	}
	if req.Approvals == 0 {
		return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument, "missing approvals")
	}
	orgID, err := s.scope.Org(ctx, req.OrgID)
	if err != nil {
		return nil, err
	}
	projectID, err := s.scope.RequestProject(ctx, orgID, req.ProjectID)
	if err != nil {
		return nil, err
	}
	err = s.scope.RowAccess(ctx, orgID, projectID, pb.CA_SetPolicy_FullMethodName, "policy")
	if err != nil {
		return nil, err
	}
	current, err := readPolicy(ctx, s.db, orgID, projectID)
	if err != nil {
		return nil, err
	}
	ttl := current.TTL()
	if req.CeremonyTTL != "" {
		ttl, err = time.ParseDuration(req.CeremonyTTL)
		if err != nil || ttl < model.MinCeremonyTTL || ttl > model.MaxCeremonyTTL {
			return nil, httperror.NewGrpcFromCtx(ctx, codes.InvalidArgument,
				"invalid ceremony TTL: a duration from %s to %s is expected",
				model.MinCeremonyTTL.String(), model.MaxCeremonyTTL.String())
		}
	}
	approvers, err := s.orgs.CountMembers(ctx, &query.CountMembersRequest{
		OrgID:     orgID.UInt64(),
		ProjectID: projectID.UInt64(),
		Roles:     approverRoles(),
	})
	if err != nil {
		return nil, shared.CallError(ctx, err, "unable to count the members who approve")
	}
	if req.Approvals > approvers {
		return nil, preconditionFailed(ctx,
			"the policy asks for %d approvals and %d members can approve at the scope", req.Approvals, approvers)
	}
	policy := &model.CaPolicy{
		OrgID:     orgID,
		ProjectID: projectID,
		Approvals: req.Approvals,
	}
	policy.SetTTL(ttl)
	return &setPolicyOp{
		s:       s,
		policy:  policy,
		current: current,
	}, nil
}

func (op *setPolicyOp) scope() (xdb.ID, xdb.ID) {
	return op.policy.OrgID, op.policy.ProjectID
}

func (op *setPolicyOp) label() string {
	return policyLabel
}

// preview is empty: a policy has no certificate, and its request says what
// it sets
func (op *setPolicyOp) preview(context.Context) (*pb.CeremonyPreview, error) {
	return new(pb.CeremonyPreview), nil
}

// run stores the policy of the scope
func (op *setPolicyOp) run(ctx context.Context, tx db.AuthorityTx) (*operationResult, error) {
	s := op.s
	policy, err := tx.SetPolicy(ctx, op.policy)
	if err != nil {
		return nil, shared.CallError(ctx, err, "failed to set the approval policy")
	}
	return &operationResult{
		afterCommit: func() {
			logger.ContextKV(ctx, xlog.NOTICE,
				"status", "policy_changed",
				"org_id", policy.OrgID.UnderscoreString(),
				"project_id", policy.ProjectID.UnderscoreString(),
				"approvals", policy.Approvals,
				"ceremony_ttl", policy.TTL().String())
			events.New(ctx, EventSource, pb.EventType_PolicyChanged, "Approval policy changed").
				Org(policy.OrgID).
				Project(policy.ProjectID).
				Reference(policy.ID).
				Description("approval policy set to %d approvals; a ceremony waits %s", policy.Approvals, policy.TTL().String()).
				Emit(s.orgs)
		},
		refID:  policy.ID,
		policy: policy.Pb(),
	}, nil
}
