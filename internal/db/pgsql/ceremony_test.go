package pgsql_test

import (
	"sync"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// approvers are the roles that approve a ceremony
var approvers = []pb.Role_Enum{pb.Role_Security, pb.Role_Admin, pb.Role_Owner}

// loginMember signs a new user in and removes it after the test
func loginMember(t *testing.T, name string) *model.User {
	t.Helper()
	id := provider.NextID()
	login := &model.Login{
		ID:         id,
		ExternalID: id.String(),
		Name:       name,
		Email:      id.String() + "@example.com",
		Provider:   pb.IDP_Github,
	}
	_, user, err := provider.LoginUser(ctx, login)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := provider.DeleteUserByEmail(ctx, login.Email)
		assert.NoError(t, err)
	})
	return user
}

func Test_Policy(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_Policy")
	project, err := provider.RegisterProject(ctx, &model.Project{OrgID: org.ID, Name: "Root"})
	require.NoError(t, err)

	_, err = provider.GetPolicy(ctx, 0, 0)
	assert.ErrorIs(t, err, db.ErrOrgRequired)

	// a scope nobody set a policy for has no row
	_, err = provider.GetPolicy(ctx, org.ID.UInt64(), 0)
	require.Error(t, err)
	assert.True(t, xdb.IsNotFoundError(err), "%v", err)
	_, err = provider.GetPolicy(ctx, org.ID.UInt64(), project.ID.UInt64())
	require.Error(t, err)
	assert.True(t, xdb.IsNotFoundError(err), "%v", err)

	def := model.DefaultPolicy(org.ID)
	assert.Equal(t, uint32(1), def.Approvals)
	assert.Equal(t, 7*24*time.Hour, def.TTL())

	_, err = provider.SetPolicy(ctx, &model.CaPolicy{Approvals: 2, CeremonyTTL: 3600})
	assert.EqualError(t, err, "invalid org ID: required")
	_, err = provider.SetPolicy(ctx, &model.CaPolicy{OrgID: org.ID, CeremonyTTL: 3600})
	assert.EqualError(t, err, "invalid approvals: at least one is required")
	_, err = provider.SetPolicy(ctx, &model.CaPolicy{OrgID: org.ID, Approvals: 2, CeremonyTTL: 60})
	assert.EqualError(t, err, "invalid ceremony TTL: 1m0s")
	_, err = provider.SetPolicy(ctx, &model.CaPolicy{OrgID: org.ID, Approvals: 2, CeremonyTTL: 91 * 24 * 3600})
	assert.EqualError(t, err, "invalid ceremony TTL: 2184h0m0s")

	orgPolicy, err := provider.SetPolicy(ctx, &model.CaPolicy{OrgID: org.ID, Approvals: 2, CeremonyTTL: 3600})
	require.NoError(t, err)
	assert.False(t, orgPolicy.ID.IsZero())
	assert.True(t, orgPolicy.ProjectID.IsZero())
	assert.Equal(t, uint32(2), orgPolicy.Approvals)
	assert.Equal(t, time.Hour, orgPolicy.TTL())
	assert.False(t, orgPolicy.UpdatedAt.IsZero())

	// the policy of the org applies to a project that set none
	got, err := provider.GetPolicy(ctx, org.ID.UInt64(), project.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, orgPolicy.ID.UInt64(), got.ID.UInt64())

	prjPolicy, err := provider.SetPolicy(ctx, &model.CaPolicy{OrgID: org.ID, ProjectID: project.ID, Approvals: 3, CeremonyTTL: 7200})
	require.NoError(t, err)
	assert.NotEqual(t, orgPolicy.ID.UInt64(), prjPolicy.ID.UInt64())

	got, err = provider.GetPolicy(ctx, org.ID.UInt64(), project.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, prjPolicy.ID.UInt64(), got.ID.UInt64(), "the policy of the project comes first")
	assert.Equal(t, uint32(3), got.Approvals)
	got, err = provider.GetPolicy(ctx, org.ID.UInt64(), 0)
	require.NoError(t, err)
	assert.Equal(t, orgPolicy.ID.UInt64(), got.ID.UInt64())
	assert.Equal(t, uint32(2), got.Approvals)

	// setting the scope again replaces the row
	replaced, err := provider.SetPolicy(ctx, &model.CaPolicy{OrgID: org.ID, Approvals: 1, CeremonyTTL: 86400})
	require.NoError(t, err)
	assert.Equal(t, orgPolicy.ID.UInt64(), replaced.ID.UInt64(), "the row is kept")
	assert.Equal(t, uint32(1), replaced.Approvals)
	assert.Equal(t, 24*time.Hour, replaced.TTL())
	assert.Equal(t, orgPolicy.CreatedAt.UTC(), replaced.CreatedAt.UTC())

	p := prjPolicy.Pb()
	assert.Equal(t, org.ID.String(), p.OrgID)
	assert.Equal(t, project.ID.String(), p.ProjectID)
	assert.Equal(t, uint32(3), p.Approvals)
	assert.Equal(t, "2h0m0s", p.CeremonyTTL)
	assert.NotEmpty(t, p.UpdatedAt)

	// the members who can approve: org-wide, and in the project
	_, err = provider.CountMembers(ctx, &query.CountMembersRequest{Roles: approvers})
	assert.ErrorIs(t, err, db.ErrOrgRequired)

	count := func(projectID xdb.ID) uint32 {
		t.Helper()
		n, err := provider.CountMembers(ctx, &query.CountMembersRequest{
			OrgID:     org.ID.UInt64(),
			ProjectID: projectID.UInt64(),
			Roles:     approvers,
		})
		require.NoError(t, err)
		return n
	}
	assert.Equal(t, uint32(1), count(xdb.ID(0)), "the Owner")
	assert.Equal(t, uint32(1), count(project.ID))

	viewer := loginMember(t, "Viewer")
	_, err = provider.AddMember(ctx, &model.Membership{OrgID: org.ID, UserID: viewer.ID, Role: pb.Role_Viewer})
	require.NoError(t, err)
	assert.Equal(t, uint32(1), count(xdb.ID(0)), "a Viewer approves nothing")

	// Security in the project only: an approver there, not in the org
	_, err = provider.AddMember(ctx, &model.Membership{OrgID: org.ID, ProjectID: project.ID, UserID: viewer.ID, Role: pb.Role_Security})
	require.NoError(t, err)
	assert.Equal(t, uint32(1), count(xdb.ID(0)))
	assert.Equal(t, uint32(2), count(project.ID))

	// a member with a grant at both scopes counts once
	_, err = provider.AddMember(ctx, &model.Membership{OrgID: org.ID, ProjectID: project.ID, UserID: owner.ID, Role: pb.Role_Admin})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), count(project.ID))

	// a policy names a project of its org
	_, other := setupOwnerAndOrg(t, "Test_Policy_Other")
	_, err = provider.SetPolicy(ctx, &model.CaPolicy{OrgID: other.ID, ProjectID: project.ID, Approvals: 2, CeremonyTTL: 3600})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "fk_ca_policy_project")
	_, err = provider.GetPolicy(ctx, other.ID.UInt64(), project.ID.UInt64())
	require.Error(t, err)
	assert.True(t, xdb.IsNotFoundError(err), "the policy of another org does not apply: %v", err)
}

// newCeremony returns a ceremony of the org that waits for the number of
// approvals, with the decision of the one who asked
func newCeremony(org *model.Org, projectID xdb.ID, owner *model.User, required uint32, request string) (*model.Ceremony, *model.CeremonyApproval) {
	status := pb.CeremonyStatus_Pending
	if required == 1 {
		status = pb.CeremonyStatus_Approved
	}
	req := []byte(request)
	m := &model.Ceremony{
		OrgID:       org.ID,
		ProjectID:   projectID,
		Type:        pb.CeremonyType_IssuerKey,
		Status:      status,
		Label:       "root",
		Description: "the first root",
		Request:     req,
		Digest:      model.CeremonyDigest(req),
		Required:    required,
		RequestedBy: owner.ID,
		Requester:   owner.Email,
		ExpiresAt:   xdb.UTC(time.Now().Add(time.Hour)),
	}
	approval := &model.CeremonyApproval{
		Principal: model.UserPrincipal(owner.ID),
		Email:     owner.Email,
		Decision:  pb.ApprovalDecision_Approved,
	}
	return m, approval
}

// decision returns the decision of a person about the ceremony
func decision(c *model.Ceremony, principal string, d pb.ApprovalDecision_Enum) *model.CeremonyApproval {
	return &model.CeremonyApproval{
		CeremonyID: xdb.NewID(c.ID.UInt64()),
		OrgID:      xdb.NewID(c.OrgID.UInt64()),
		Principal:  principal,
		Email:      principal + "@example.com",
		Decision:   d,
		Comment:    "checked",
		Digest:     c.Digest,
	}
}

func Test_Ceremony(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_Ceremony")
	_, otherOrg := setupOwnerAndOrg(t, "Test_Ceremony_Other")
	project, err := provider.RegisterProject(ctx, &model.Project{OrgID: org.ID, Name: "Root"})
	require.NoError(t, err)

	m, first := newCeremony(org, xdb.ID(0), owner, 3, "request-1")

	_, err = provider.RegisterCeremony(ctx, m, nil)
	assert.EqualError(t, err, "the approval of the requester is required")

	bad := *m
	bad.Digest = model.CeremonyDigest([]byte("another request"))
	_, err = provider.RegisterCeremony(ctx, &bad, first)
	assert.EqualError(t, err, "invalid ceremony digest")
	bad = *m
	bad.OrgID = xdb.ID(0)
	_, err = provider.RegisterCeremony(ctx, &bad, first)
	assert.EqualError(t, err, "invalid org ID: required")
	bad = *m
	bad.RequestedBy = xdb.ID(0)
	_, err = provider.RegisterCeremony(ctx, &bad, first)
	assert.EqualError(t, err, "invalid requester: required")
	_, err = provider.RegisterCeremony(ctx, m, &model.CeremonyApproval{Decision: pb.ApprovalDecision_Approved})
	assert.EqualError(t, err, "invalid principal: required")

	require.NoError(t, m.SetPreview(&pb.CeremonyPreview{Subject: "CN=Root", IsCA: true, PathLen: 1}))
	c, err := provider.RegisterCeremony(ctx, m, first)
	require.NoError(t, err)
	assert.False(t, c.ID.IsZero())
	assert.Equal(t, pb.CeremonyStatus_Pending, c.Status)
	assert.Equal(t, []byte("request-1"), c.Request, "the request is stored as it was encoded")
	assert.Equal(t, m.Digest, c.Digest)
	assert.Equal(t, uint32(3), c.Required)
	assert.Equal(t, owner.ID.UInt64(), c.RequestedBy.UInt64())
	assert.True(t, c.RefID.IsZero())
	assert.True(t, c.LockedUntil.IsZero())
	assert.True(t, c.ExecutedAt.IsZero())
	preview, err := c.GetPreview()
	require.NoError(t, err)
	assert.Equal(t, "CN=Root", preview.Subject)
	assert.True(t, preview.IsCA)
	assert.Equal(t, int32(1), preview.PathLen)

	got, err := provider.GetCeremony(ctx, c.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, c.ID.UInt64(), got.ID.UInt64())
	_, err = provider.GetCeremony(ctx, provider.NextID().UInt64())
	require.Error(t, err)
	assert.True(t, xdb.IsNotFoundError(err), "%v", err)

	approvals := func(orgID xdb.ID, ids ...uint64) model.CeremonyApprovalSlice {
		t.Helper()
		res, err := provider.GetCeremonyApprovals(ctx, &query.GetCeremonyApprovalsRequest{
			OrgID:       orgID.UInt64(),
			CeremonyIDs: ids,
		})
		require.NoError(t, err)
		return res
	}
	_, err = provider.GetCeremonyApprovals(ctx, &query.GetCeremonyApprovalsRequest{CeremonyIDs: []uint64{c.ID.UInt64()}})
	assert.ErrorIs(t, err, db.ErrOrgRequired)
	assert.Empty(t, approvals(org.ID))
	assert.Empty(t, approvals(otherOrg.ID, c.ID.UInt64()), "the decisions of another org are not returned")
	pageApprovals, err := provider.GetCeremonyApprovals(ctx, &query.GetCeremonyApprovalsRequest{
		AllOrgs:     true,
		CeremonyIDs: []uint64{c.ID.UInt64()},
	})
	require.NoError(t, err)
	assert.Equal(t, approvals(org.ID, c.ID.UInt64()), pageApprovals)

	// the one who asked is the first approver
	list := approvals(org.ID, c.ID.UInt64())
	require.Len(t, list, 1)
	assert.Equal(t, model.UserPrincipal(owner.ID), list[0].Principal)
	assert.Equal(t, pb.ApprovalDecision_Approved, list[0].Decision)
	assert.Equal(t, c.Digest, list[0].Digest)
	assert.Equal(t, uint32(1), list.Approved())

	// the same person does not count twice
	_, err = provider.DecideCeremony(ctx, decision(c, model.UserPrincipal(owner.ID), pb.ApprovalDecision_Approved))
	require.Error(t, err)
	assert.True(t, db.IsUniqueViolation(err, db.UniqueCeremonyApproval), "%v", err)
	got, err = provider.GetCeremony(ctx, c.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Pending, got.Status)
	assert.Len(t, approvals(org.ID, c.ID.UInt64()), 1)

	// an approval of another request than the stored one
	other := decision(c, "user:second", pb.ApprovalDecision_Approved)
	other.Digest = model.CeremonyDigest([]byte("another request"))
	_, err = provider.DecideCeremony(ctx, other)
	assert.ErrorIs(t, err, db.ErrCeremonyState)
	// a ceremony of another org
	other = decision(c, "user:second", pb.ApprovalDecision_Approved)
	other.OrgID = otherOrg.ID
	_, err = provider.DecideCeremony(ctx, other)
	assert.ErrorIs(t, err, db.ErrCeremonyState)
	_, err = provider.DecideCeremony(ctx, &model.CeremonyApproval{OrgID: org.ID, CeremonyID: c.ID})
	assert.EqualError(t, err, "invalid principal: required")

	second, err := provider.DecideCeremony(ctx, decision(c, "user:second", pb.ApprovalDecision_Approved))
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Pending, second.Status, "two of three")

	// no execution before the approvals
	claim := func(id xdb.ID, lease time.Duration) (*model.Ceremony, error) {
		return provider.ClaimCeremony(ctx, &query.ClaimCeremonyRequest{
			ID:    id.UInt64(),
			OrgID: org.ID.UInt64(),
			From:  []pb.CeremonyStatus_Enum{pb.CeremonyStatus_Approved, pb.CeremonyStatus_Failed},
			Lease: lease,
		})
	}
	_, err = claim(c.ID, time.Minute)
	assert.ErrorIs(t, err, db.ErrCeremonyState)

	third, err := provider.DecideCeremony(ctx, decision(c, "user:third", pb.ApprovalDecision_Approved))
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Approved, third.Status)
	list = approvals(org.ID, c.ID.UInt64())
	require.Len(t, list, 3)
	assert.Equal(t, "user:second", list[1].Principal, "oldest first")
	assert.Equal(t, "checked", list[1].Comment)
	assert.Equal(t, uint32(3), list.Approved())

	// an Approved ceremony takes no more decisions
	_, err = provider.DecideCeremony(ctx, decision(c, "user:fourth", pb.ApprovalDecision_Approved))
	assert.ErrorIs(t, err, db.ErrCeremonyState)
	_, err = provider.DecideCeremony(ctx, decision(c, "user:fourth", pb.ApprovalDecision_Rejected))
	assert.ErrorIs(t, err, db.ErrCeremonyState)
	assert.Len(t, approvals(org.ID, c.ID.UInt64()), 3, "a refused decision is not recorded")

	// a refusal ends a Pending ceremony
	m2, first2 := newCeremony(org, project.ID, owner, 2, "request-2")
	m2.Type = pb.CeremonyType_IssuerCertificate
	c2, err := provider.RegisterCeremony(ctx, m2, first2)
	require.NoError(t, err)
	assert.Equal(t, project.ID.UInt64(), c2.ProjectID.UInt64())
	rejected, err := provider.DecideCeremony(ctx, decision(c2, "user:second", pb.ApprovalDecision_Rejected))
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Rejected, rejected.Status)
	list = approvals(org.ID, c2.ID.UInt64())
	require.Len(t, list, 2)
	assert.Equal(t, pb.ApprovalDecision_Rejected, list[1].Decision)
	assert.Equal(t, uint32(1), list.Approved())
	by := approvals(org.ID, c.ID.UInt64(), c2.ID.UInt64()).ByCeremony()
	assert.Len(t, by[c.ID.UInt64()], 3)
	assert.Len(t, by[c2.ID.UInt64()], 2)

	// a ceremony that needs one approval is Approved at once
	m3, first3 := newCeremony(org, xdb.ID(0), owner, 1, "request-3")
	m3.Type = pb.CeremonyType_PolicyChange
	c3, err := provider.RegisterCeremony(ctx, m3, first3)
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Approved, c3.Status)

	// a ceremony whose time passed is Expired, though its row waits
	m4, first4 := newCeremony(org, xdb.ID(0), owner, 2, "request-4")
	m4.ExpiresAt = xdb.UTC(time.Now().Add(-time.Minute))
	c4, err := provider.RegisterCeremony(ctx, m4, first4)
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Pending, c4.Status)
	assert.Equal(t, pb.CeremonyStatus_Expired, c4.StatusAt(time.Now()))
	_, err = provider.DecideCeremony(ctx, decision(c4, "user:second", pb.ApprovalDecision_Approved))
	assert.ErrorIs(t, err, db.ErrCeremonyState)
	cancel := func(id xdb.ID) (*model.Ceremony, error) {
		return provider.UpdateCeremonyStatus(ctx, &query.UpdateCeremonyStatusRequest{
			ID:     id.UInt64(),
			OrgID:  org.ID.UInt64(),
			From:   model.CeremonyWaits(),
			Status: pb.CeremonyStatus_Canceled,
		})
	}
	_, err = cancel(c4.ID)
	assert.ErrorIs(t, err, db.ErrCeremonyState)

	m5, first5 := newCeremony(org, xdb.ID(0), owner, 1, "request-5")
	m5.ExpiresAt = xdb.UTC(time.Now().Add(-time.Minute))
	c5, err := provider.RegisterCeremony(ctx, m5, first5)
	require.NoError(t, err)
	_, err = claim(c5.ID, time.Minute)
	assert.ErrorIs(t, err, db.ErrCeremonyState, "an expired ceremony is not executed")

	// lists: newest first, by scope, status and type
	_, err = provider.ListCeremonies(ctx, &query.ListCeremoniesRequest{})
	assert.ErrorIs(t, err, db.ErrOrgScopeRequired)

	ids := func(req *query.ListCeremoniesRequest) []uint64 {
		t.Helper()
		req.OrgID = org.ID.UInt64()
		res, err := provider.ListCeremonies(ctx, req)
		require.NoError(t, err)
		return res.Rows.IDs()
	}
	id := func(rows ...*model.Ceremony) []uint64 {
		res := make([]uint64, len(rows))
		for i, r := range rows {
			res[i] = r.ID.UInt64()
		}
		return res
	}
	assert.Equal(t, id(c5, c4, c3, c2, c), ids(&query.ListCeremoniesRequest{}))
	assert.Equal(t, id(c2), ids(&query.ListCeremoniesRequest{ProjectID: project.ID.UInt64()}))
	assert.Equal(t, id(c5, c4, c3, c), ids(&query.ListCeremoniesRequest{ProjectIDs: []uint64{}}), "the org-wide rows")
	assert.Equal(t, id(c5, c4, c3, c2, c), ids(&query.ListCeremoniesRequest{ProjectIDs: []uint64{project.ID.UInt64()}}))
	assert.Equal(t, id(c3, c), ids(&query.ListCeremoniesRequest{Status: pb.CeremonyStatus_Approved}), "not the expired one")
	assert.Empty(t, ids(&query.ListCeremoniesRequest{Status: pb.CeremonyStatus_Pending}))
	assert.Equal(t, id(c5, c4), ids(&query.ListCeremoniesRequest{Status: pb.CeremonyStatus_Expired}))
	assert.Equal(t, id(c5, c4), ids(&query.ListCeremoniesRequest{Status: pb.CeremonyStatus_Expired, ProjectIDs: []uint64{project.ID.UInt64()}}))
	assert.Equal(t, id(c2), ids(&query.ListCeremoniesRequest{Status: pb.CeremonyStatus_Rejected}))
	assert.Equal(t, id(c3), ids(&query.ListCeremoniesRequest{Type: pb.CeremonyType_PolicyChange}))
	assert.Empty(t, ids(&query.ListCeremoniesRequest{Type: pb.CeremonyType_IssuerImport}))

	page, err := provider.ListCeremonies(ctx, &query.ListCeremoniesRequest{OrgID: org.ID.UInt64(), Limit: 2})
	require.NoError(t, err)
	assert.Equal(t, id(c5, c4), page.Rows.IDs())
	require.True(t, page.HasNextPage)
	require.NotNil(t, page.NextPage())
	cursor, err := query.ParseCursor(page.Cursor)
	require.NoError(t, err)
	page, err = provider.ListCeremonies(ctx, &query.ListCeremoniesRequest{OrgID: org.ID.UInt64(), Limit: 3, Cursor: cursor})
	require.NoError(t, err)
	assert.Equal(t, id(c3, c2, c), page.Rows.IDs())
	assert.False(t, page.HasNextPage)
	assert.Nil(t, page.NextPage())

	other2, err := provider.ListCeremonies(ctx, &query.ListCeremoniesRequest{OrgID: otherOrg.ID.UInt64()})
	require.NoError(t, err)
	assert.Empty(t, other2.Rows)

	// the execution: a claim, then its result
	_, err = provider.ClaimCeremony(ctx, &query.ClaimCeremonyRequest{ID: c.ID.UInt64()})
	assert.ErrorIs(t, err, db.ErrOrgRequired)
	_, err = claim(c.ID, 0)
	assert.EqualError(t, err, "the lease is required")
	_, err = provider.ClaimCeremony(ctx, &query.ClaimCeremonyRequest{
		ID:    c.ID.UInt64(),
		OrgID: otherOrg.ID.UInt64(),
		From:  []pb.CeremonyStatus_Enum{pb.CeremonyStatus_Approved},
		Lease: time.Minute,
	})
	assert.ErrorIs(t, err, db.ErrCeremonyState, "a ceremony of another org")

	claimed, err := claim(c.ID, time.Minute)
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Approved, claimed.Status)
	require.False(t, claimed.LockedUntil.IsZero())
	assert.True(t, claimed.LockedUntil.UTC().After(time.Now()))

	// the lease holds the ceremony
	_, err = claim(c.ID, time.Minute)
	assert.ErrorIs(t, err, db.ErrCeremonyState)
	_, err = cancel(c.ID)
	assert.ErrorIs(t, err, db.ErrCeremonyState, "a ceremony that is being executed is not canceled")

	complete := func(id xdb.ID, status pb.CeremonyStatus_Enum, lease xdb.Time, refID uint64, msg string) (*model.Ceremony, error) {
		return provider.CompleteCeremony(ctx, &query.CompleteCeremonyRequest{
			ID:          id.UInt64(),
			OrgID:       org.ID.UInt64(),
			Status:      status,
			RefID:       refID,
			Error:       msg,
			ExecutedBy:  owner.Email,
			LockedUntil: lease,
		})
	}
	_, err = complete(c.ID, pb.CeremonyStatus_Canceled, claimed.LockedUntil, 0, "")
	assert.EqualError(t, err, "invalid status of an execution: Canceled")
	_, err = provider.CompleteCeremony(ctx, &query.CompleteCeremonyRequest{ID: c.ID.UInt64(), Status: pb.CeremonyStatus_Failed})
	assert.ErrorIs(t, err, db.ErrOrgRequired)

	// a failure of another claim than the one that holds the ceremony
	_, err = complete(c.ID, pb.CeremonyStatus_Failed, xdb.UTC(claimed.LockedUntil.UTC().Add(time.Second)), 0, "late")
	assert.ErrorIs(t, err, db.ErrCeremonyState)

	// a failure whose message ends in a part of a character is not text the
	// database stores: the ceremony stays claimed
	_, err = complete(c.ID, pb.CeremonyStatus_Failed, claimed.LockedUntil, 0, "the provider refused the key: é"[:len("the provider refused the key: é")-1])
	assert.ErrorContains(t, err, "invalid byte sequence")
	_, err = claim(c.ID, time.Minute)
	assert.ErrorIs(t, err, db.ErrCeremonyState)

	failed, err := complete(c.ID, pb.CeremonyStatus_Failed, claimed.LockedUntil, 0, "the provider refused the key")
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Failed, failed.Status)
	assert.Equal(t, "the provider refused the key", failed.Error)
	assert.Equal(t, owner.Email, failed.ExecutedBy)
	assert.False(t, failed.ExecutedAt.IsZero())
	assert.True(t, failed.LockedUntil.IsZero(), "the lease is released")
	assert.True(t, failed.RefID.IsZero())
	assert.Len(t, approvals(org.ID, c.ID.UInt64()), 3, "a Failed ceremony keeps its approvals")

	// a Failed ceremony is executed again
	claimed, err = claim(c.ID, time.Minute)
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Failed, claimed.Status)
	refID := provider.NextID().UInt64()
	executed, err := complete(c.ID, pb.CeremonyStatus_Executed, claimed.LockedUntil, refID, "")
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Executed, executed.Status)
	assert.Equal(t, refID, executed.RefID.UInt64())
	assert.Empty(t, executed.Error)
	assert.True(t, executed.LockedUntil.IsZero())
	assert.Equal(t, pb.CeremonyStatus_Executed, executed.StatusAt(time.Now().Add(48*time.Hour)), "an executed ceremony does not expire")

	_, err = claim(c.ID, time.Minute)
	assert.ErrorIs(t, err, db.ErrCeremonyState, "a ceremony is executed once")
	_, err = cancel(c.ID)
	assert.ErrorIs(t, err, db.ErrCeremonyState)
	// a failure that comes after another call executed the ceremony
	_, err = complete(c.ID, pb.CeremonyStatus_Failed, claimed.LockedUntil, 0, "late")
	assert.ErrorIs(t, err, db.ErrCeremonyState)

	// a lease that lapsed lets the ceremony be claimed again
	lapsed, err := claim(c3.ID, time.Millisecond)
	require.NoError(t, err)
	var again *model.Ceremony
	require.Eventually(t, func() bool {
		again, err = claim(c3.ID, time.Minute)
		return err == nil
	}, 5*time.Second, 20*time.Millisecond)
	assert.True(t, again.LockedUntil.UTC().After(lapsed.LockedUntil.UTC()))
	// the failure of the first claim is not recorded over the second
	_, err = complete(c3.ID, pb.CeremonyStatus_Failed, lapsed.LockedUntil, 0, "late")
	assert.ErrorIs(t, err, db.ErrCeremonyState)
	// A superseded claim cannot commit its operation, even on success.
	_, err = provider.GetPolicy(ctx, org.ID.UInt64(), 0)
	require.True(t, xdb.IsNotFoundError(err), "%v", err)
	err = provider.WithAuthorityTx(ctx, org.ID.UInt64(), true, func(tx db.AuthorityTx) error {
		proposed := model.DefaultPolicy(org.ID)
		proposed.Approvals = 3
		_, err := tx.SetPolicy(ctx, proposed)
		if err != nil {
			return err
		}
		_, err = tx.CompleteCeremony(ctx, &query.CompleteCeremonyRequest{
			ID:          c3.ID.UInt64(),
			OrgID:       org.ID.UInt64(),
			Status:      pb.CeremonyStatus_Executed,
			LockedUntil: lapsed.LockedUntil,
			RefID:       refID,
			ExecutedBy:  owner.Email,
		})
		return err
	})
	require.ErrorIs(t, err, db.ErrCeremonyState)
	_, err = provider.GetPolicy(ctx, org.ID.UInt64(), 0)
	require.True(t, xdb.IsNotFoundError(err), "the policy write must be rolled back: %v", err)
	executed, err = complete(c3.ID, pb.CeremonyStatus_Executed, again.LockedUntil, refID, "")
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Executed, executed.Status)

	// cancel: a ceremony that waits
	m6, first6 := newCeremony(org, xdb.ID(0), owner, 2, "request-6")
	c6, err := provider.RegisterCeremony(ctx, m6, first6)
	require.NoError(t, err)
	_, err = provider.UpdateCeremonyStatus(ctx, &query.UpdateCeremonyStatusRequest{ID: c6.ID.UInt64(), Status: pb.CeremonyStatus_Canceled})
	assert.ErrorIs(t, err, db.ErrOrgRequired)
	canceled, err := cancel(c6.ID)
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Canceled, canceled.Status)
	_, err = cancel(c6.ID)
	assert.ErrorIs(t, err, db.ErrCeremonyState)
	_, err = provider.DecideCeremony(ctx, decision(c6, "user:second", pb.ApprovalDecision_Approved))
	assert.ErrorIs(t, err, db.ErrCeremonyState)

	p, err := executed.Pb(time.Now())
	require.NoError(t, err)
	assert.Equal(t, c3.ID.String(), p.ID)
	assert.Equal(t, org.ID.String(), p.OrgID)
	assert.Empty(t, p.ProjectID)
	assert.Equal(t, pb.CeremonyType_PolicyChange, p.Type)
	assert.Equal(t, pb.CeremonyStatus_Executed, p.Status)
	assert.Equal(t, c3.Digest, p.Digest)
	assert.Equal(t, uint32(1), p.Required)
	assert.Equal(t, owner.ID.String(), p.RequestedBy)
	assert.Equal(t, owner.Email, p.Requester)
	assert.Equal(t, owner.Email, p.ExecutedBy)
	assert.NotEmpty(t, p.ExecutedAt)
	assert.NotEmpty(t, p.ExpiresAt)
	assert.Empty(t, p.Request, "the caller adds the request")
	assert.Empty(t, p.Approvals)
	expired, err := c4.Pb(time.Now())
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Expired, expired.Status)
}

// Test_Ceremony_Concurrent runs the moves that must be counted one after
// the other at once: the decisions of different people, and the claims of
// an execution
func Test_Ceremony_Concurrent(t *testing.T) {
	owner, org := setupOwnerAndOrg(t, "Test_Ceremony_Concurrent")

	const (
		required = 5
		people   = 12
	)
	m, first := newCeremony(org, xdb.ID(0), owner, required, "request-concurrent")
	c, err := provider.RegisterCeremony(ctx, m, first)
	require.NoError(t, err)
	id, orgID, digest := c.ID.UInt64(), c.OrgID.UInt64(), c.Digest

	// the requester approved: of the people who approve at once, exactly
	// the number the ceremony still needs are recorded
	var wg sync.WaitGroup
	errs := make([]error, people)
	for i := range people {
		wg.Go(func() {
			_, errs[i] = provider.DecideCeremony(ctx, &model.CeremonyApproval{
				CeremonyID: xdb.NewID(id),
				OrgID:      xdb.NewID(orgID),
				Principal:  "user:" + xdb.IDString(uint64(1000+i)),
				Decision:   pb.ApprovalDecision_Approved,
				Digest:     digest,
			})
		})
	}
	wg.Wait()

	var recorded int
	for _, err := range errs {
		if err == nil {
			recorded++
			continue
		}
		assert.ErrorIs(t, err, db.ErrCeremonyState)
	}
	assert.Equal(t, required-1, recorded)

	got, err := provider.GetCeremony(ctx, id)
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Approved, got.Status)
	list, err := provider.GetCeremonyApprovals(ctx, &query.GetCeremonyApprovalsRequest{OrgID: orgID, CeremonyIDs: []uint64{id}})
	require.NoError(t, err)
	assert.Len(t, list, required)
	assert.Equal(t, uint32(required), list.Approved())

	// of the executions that start at once, one gets the ceremony
	claims := make([]error, people)
	for i := range people {
		wg.Go(func() {
			_, claims[i] = provider.ClaimCeremony(ctx, &query.ClaimCeremonyRequest{
				ID:    id,
				OrgID: orgID,
				From:  []pb.CeremonyStatus_Enum{pb.CeremonyStatus_Approved, pb.CeremonyStatus_Failed},
				Lease: time.Minute,
			})
		})
	}
	wg.Wait()

	var won int
	for _, err := range claims {
		if err == nil {
			won++
			continue
		}
		assert.ErrorIs(t, err, db.ErrCeremonyState)
	}
	assert.Equal(t, 1, won)
}
