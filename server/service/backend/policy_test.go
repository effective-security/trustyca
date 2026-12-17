package backend

import (
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

func TestService_GetPolicy(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	ctx := testCtx(orgUserUser, "1")

	_, err := svc.GetPolicy(ctx, nil)
	assert.EqualError(t, err, "bad_request: missing request")
	_, err = svc.GetPolicy(testCtx(orgUserUser, ""), &privpb.GetPolicyRequest{})
	assert.EqualError(t, err, "forbidden: org not selected")
	_, err = svc.GetPolicy(ctx, &privpb.GetPolicyRequest{ProjectID: "301"})
	assert.EqualError(t, err, "not_found: project not found")
	_, err = svc.GetPolicy(serviceCtx("trustyca-ra"), &privpb.GetPolicyRequest{})
	assert.EqualError(t, err, "bad_request: org ID is required")

	// a scope without a policy has the default: one approval, a week
	res, err := svc.GetPolicy(ctx, &privpb.GetPolicyRequest{})
	require.NoError(t, err)
	assert.Equal(t, "1", res.OrgID)
	assert.Empty(t, res.ProjectID)
	assert.Equal(t, uint32(1), res.Approvals)
	assert.Equal(t, "168h0m0s", res.CeremonyTTL)
	assert.Empty(t, res.UpdatedAt, "the default was never set")

	// the policy of the org applies to its projects
	tca.ceremonies.policy(testOrgID(), xdb.ID(0), 2)
	res, err = svc.GetPolicy(ctx, &privpb.GetPolicyRequest{ProjectID: "201"})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), res.Approvals)
	assert.Empty(t, res.ProjectID, "the policy is the one of the org")
	assert.NotEmpty(t, res.UpdatedAt)

	// until a project has its own
	tca.ceremonies.policy(testOrgID(), xdb.NewID(201), 3)
	res, err = svc.GetPolicy(ctx, &privpb.GetPolicyRequest{ProjectID: "201"})
	require.NoError(t, err)
	assert.Equal(t, uint32(3), res.Approvals)
	assert.Equal(t, "201", res.ProjectID)
	res, err = svc.GetPolicy(ctx, &privpb.GetPolicyRequest{ProjectID: "202"})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), res.Approvals)
	res, err = svc.GetPolicy(ctx, &privpb.GetPolicyRequest{})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), res.Approvals)

	// another org has its own policy: the default here
	res, err = svc.GetPolicy(testCtx(orgUserUser, "2"), &privpb.GetPolicyRequest{})
	require.NoError(t, err)
	assert.Equal(t, "2", res.OrgID)
	assert.Equal(t, uint32(1), res.Approvals)
}

func TestService_SetPolicy(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca := newTestCA(t, ctrl)
	svc := tca.service()
	owner := testCtx(orgOwnerUser, "1")
	valid := func() *privpb.SetPolicyRequest {
		return &privpb.SetPolicyRequest{Approvals: 2}
	}
	refused := func(change func(req *privpb.SetPolicyRequest), exp string) {
		t.Helper()
		req := valid()
		change(req)
		_, err := svc.SetPolicy(owner, req)
		assert.EqualError(t, err, exp)
	}

	// the request
	_, err := svc.SetPolicy(owner, nil)
	assert.EqualError(t, err, "bad_request: missing request")
	_, err = tca.noCA().SetPolicy(owner, valid())
	assert.EqualError(t, err, "unavailable: CA is not configured")
	refused(func(req *privpb.SetPolicyRequest) { req.Approvals = 0 }, "bad_request: missing approvals")
	refused(func(req *privpb.SetPolicyRequest) { req.ProjectID = "301" }, "not_found: project not found")
	const ttlError = "bad_request: invalid ceremony TTL: a duration from 1h0m0s to 2160h0m0s is expected"
	refused(func(req *privpb.SetPolicyRequest) { req.CeremonyTTL = "week" }, ttlError)
	refused(func(req *privpb.SetPolicyRequest) { req.CeremonyTTL = "59m" }, ttlError)
	refused(func(req *privpb.SetPolicyRequest) { req.CeremonyTTL = "2161h" }, ttlError)

	// an org cannot ask for more approvals than it has people to give
	refused(func(req *privpb.SetPolicyRequest) { req.Approvals = testApprovers + 1 },
		"conflict: the policy asks for 4 approvals and 3 members can approve at the scope")

	// the policy is the Owner's, also for a caller the interceptor let in
	_, err = svc.SetPolicy(testCtx(orgAdminUser, "1"), valid())
	assert.EqualError(t, err, "forbidden: access denied")
	_, err = svc.SetPolicy(testCtx(strangerUser, "1"), valid())
	assert.EqualError(t, err, "not_found: policy not found")
	assert.Zero(t, tca.events.count(pb.EventType_PolicyChanged))

	// the Owner sets the policy of the org while one approval is enough
	req := valid()
	req.CeremonyTTL = "48h"
	res, err := svc.SetPolicy(owner, req)
	require.NoError(t, err)
	assert.Equal(t, "1", res.OrgID)
	assert.Empty(t, res.ProjectID)
	assert.Equal(t, uint32(2), res.Approvals)
	assert.Equal(t, "48h0m0s", res.CeremonyTTL)
	assert.NotEmpty(t, res.UpdatedAt)
	evt := tca.events.last(pb.EventType_PolicyChanged)
	require.NotNil(t, evt)
	assert.Equal(t, uint64(1), evt.OrgID.UInt64())
	assert.Equal(t, "approval policy set to 2 approvals; a ceremony waits 48h0m0s", evt.Description.String())

	// from then on the policy is under itself: one person does not lower it
	_, err = svc.SetPolicy(owner, &privpb.SetPolicyRequest{Approvals: 1})
	assert.EqualError(t, err, "conflict: a ceremony with 2 approvals is required")
	_, err = svc.SetPolicy(owner, &privpb.SetPolicyRequest{ProjectID: "201", Approvals: 1})
	assert.EqualError(t, err, "conflict: a ceremony with 2 approvals is required", "nor for a project of the org")
	assert.Equal(t, 1, tca.events.count(pb.EventType_PolicyChanged))

	// the operator is not above the policy of an org
	tca.orgsdb.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil).AnyTimes()
	_, err = svc.SetPolicy(operatorCtx("9"), &privpb.SetPolicyRequest{OrgID: "1", Approvals: 1})
	assert.EqualError(t, err, "conflict: a ceremony with 2 approvals is required")

	// the change is a ceremony: an Admin may run ceremonies, not this one
	change := &privpb.CreateCeremonyRequest{
		Description:  "one approval again",
		PolicyChange: &privpb.SetPolicyRequest{Approvals: 1},
	}
	_, err = svc.CreateCeremony(testCtx(orgAdminUser, "1"), change)
	assert.EqualError(t, err, "forbidden: access denied")
	c, err := svc.CreateCeremony(owner, change)
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyType_PolicyChange, c.Type)
	assert.Equal(t, pb.CeremonyStatus_Pending, c.Status)
	assert.Equal(t, "approval policy", c.Label)
	assert.Equal(t, uint32(2), c.Required)
	assert.JSONEq(t, `{"OrgID":"1","Approvals":1}`, c.Request)
	// the time to wait is the one of the policy in force
	waits := xdb.ParseTime(c.ExpiresAt).UTC().Sub(xdb.ParseTime(c.CreatedAt).UTC())
	assert.InDelta(t, float64(48*3600), waits.Seconds(), 5)

	c, err = svc.ApproveCeremony(testCtx(orgSecurityUser, "1"), &privpb.ApproveCeremonyRequest{ID: c.ID, Digest: c.Digest})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Approved, c.Status)
	// the one who executes is the one who changes the policy: an Owner
	_, err = svc.ExecuteCeremony(testCtx(orgAdminUser, "1"), &privpb.ExecuteCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "forbidden: access denied")
	assert.Equal(t, pb.CeremonyStatus_Approved, tca.ceremonies.row(c.ID).Status, "a refusal is no failure of the ceremony")
	done, err := svc.ExecuteCeremony(owner, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Executed, done.Ceremony.Status)
	require.NotNil(t, done.Policy)
	assert.Equal(t, uint32(1), done.Policy.Approvals)
	assert.Equal(t, "48h0m0s", done.Policy.CeremonyTTL, "a change that names no time keeps it")
	assert.Nil(t, done.Issuer)
	assert.Equal(t, 2, tca.events.count(pb.EventType_PolicyChanged))

	// a project has its own policy
	res, err = svc.SetPolicy(owner, &privpb.SetPolicyRequest{ProjectID: "201", Approvals: 3})
	require.NoError(t, err)
	assert.Equal(t, "201", res.ProjectID)
	assert.Equal(t, uint32(3), res.Approvals)
	assert.Equal(t, "48h0m0s", res.CeremonyTTL, "the time of the policy that applied")
	got, err := svc.GetPolicy(owner, &privpb.GetPolicyRequest{})
	require.NoError(t, err)
	assert.Equal(t, uint32(1), got.Approvals)
}
