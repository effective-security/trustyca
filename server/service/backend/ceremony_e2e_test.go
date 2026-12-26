package backend_test

import (
	"context"
	"maps"
	"sync"
	"testing"
	"time"

	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/xhttp/identity"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/appcontainer"
	"github.com/effective-security/trustyca/server/service/backend"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// The labels of the authority the ceremony test creates in its org
const (
	ceremonyRootLabel   = "CEREMONY_ROOT"
	ceremonyRootProfile = "ceremony_root"
	// ceremonyExecutors is the number of calls that execute one ceremony at
	// once
	ceremonyExecutors = 6
	// eventsWait and eventsTick are how long and how often the test looks
	// for the events of the org, which are written in the background
	eventsWait = 10 * time.Second
	eventsTick = 50 * time.Millisecond
)

// memberCtx returns the context of a call of a member of the org, as the
// CA service passes it to the backend of its process: the user and the org
// of the token. The grants are resolved from the DB.
func memberCtx(user *model.User, orgID string) context.Context {
	claims := map[string]any{
		"sub":            user.ID.String(),
		"email":          user.Email,
		authctx.ClaimOrg: orgID,
	}
	uid := identity.NewIdentity("user", user.ID.String(), orgID, claims, "tok", "Bearer", identity.MethodJWT)
	return authctx.NewTrustyCtx(context.Background(), identity.NewRequestContext(uid, "/test"))
}

// TestService_Ceremony_EndToEnd runs the approvals of an org over the
// configured database with the grants of its members: the Owner asks for
// two approvals, from then on an Admin makes the root of the org by a
// ceremony that a Security officer approves, the calls that execute it at
// once make one root, and the policy is lowered by a ceremony of its own.
func TestService_Ceremony_EndToEnd(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	ctx := context.Background()

	closer := appcontainer.NewCloser(4)
	t.Cleanup(func() { _ = closer.Close() })
	container, err := appcontainer.NewContainerFactory(closer).
		WithConfigurationProvider(func() (*config.Configuration, error) {
			return testutils.LoadConfig("UNIT_TEST")
		}).
		CreateContainerWithDependencies()
	require.NoError(t, err)
	var provider db.Provider
	require.NoError(t, container.Invoke(func(p db.Provider) { provider = p }))

	server, err := gserver.Start("CeremonyTest", &gserver.Config{
		ListenURLs: []string{testutils.CreateURL("http", "")},
		Services:   []string{backend.ServiceName},
	}, container, map[string]gserver.ServiceFactory{
		backend.ServiceName: backend.Factory,
	})
	require.NoError(t, err)
	t.Cleanup(server.Close)
	svc := server.Service(backend.ServiceName).(privpb.BackendServer)

	// the org of the test: an Owner, an Admin, a Security officer and a
	// Viewer
	login := func(name string) *model.User {
		t.Helper()
		id := provider.NextID()
		m := &model.Login{
			ID:         id,
			ExternalID: id.String(),
			Name:       name,
			Email:      id.String() + "@example.com",
			Provider:   pb.IDP_Github,
		}
		_, user, err := provider.LoginUser(ctx, m)
		require.NoError(t, err)
		t.Cleanup(func() { _, _ = provider.DeleteUserByEmail(ctx, m.Email) })
		return user
	}
	ownerUser := login("Ceremony Owner")
	org, err := provider.RegisterOrg(ctx, &model.Org{Name: "Ceremony Org"}, ownerUser.ID.UInt64())
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = provider.DeleteOrg(ctx, org.ID.UInt64()) })
	orgID := org.ID.String()
	member := func(name string, role pb.Role_Enum) context.Context {
		t.Helper()
		user := login(name)
		_, err := provider.AddMember(ctx, &model.Membership{
			OrgID:  org.ID,
			UserID: user.ID,
			Role:   role,
		})
		require.NoError(t, err)
		return memberCtx(user, orgID)
	}
	owner := memberCtx(ownerUser, orgID)
	admin := member("Ceremony Admin", pb.Role_Admin)
	security := member("Ceremony Security", pb.Role_Security)
	viewer := member("Ceremony Viewer", pb.Role_Viewer)

	rootProfile, err := svc.RegisterProfile(admin, &privpb.RegisterProfileRequest{
		Profile: &pb.CertProfile{
			Label:       ceremonyRootProfile,
			IssuerLabel: model.AnyIssuerLabel,
			Expiry:      "8760h",
			Backdate:    "30m",
			Usages:      []string{"cert sign", "crl sign"},
			CAConstraint: &pb.CAConstraint{
				IsCA:       true,
				MaxPathLen: -1,
			},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = provider.DeleteProfile(ctx, org.ID.UInt64(), mustID(t, rootProfile.ID)) })

	// the policy: the Owner's, and no more approvals than the org has
	// people to give them
	policy, err := svc.GetPolicy(viewer, &privpb.GetPolicyRequest{})
	require.NoError(t, err)
	assert.Equal(t, uint32(1), policy.Approvals)
	_, err = svc.SetPolicy(admin, &privpb.SetPolicyRequest{Approvals: 2})
	requireStatus(t, err, codes.PermissionDenied, "access denied")
	_, err = svc.SetPolicy(owner, &privpb.SetPolicyRequest{Approvals: 4})
	requireStatus(t, err, codes.FailedPrecondition, "the policy asks for 4 approvals and 3 members can approve at the scope")
	policy, err = svc.SetPolicy(owner, &privpb.SetPolicyRequest{Approvals: 2, CeremonyTTL: "24h"})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), policy.Approvals)
	assert.Equal(t, "24h0m0s", policy.CeremonyTTL)
	assert.Equal(t, orgID, policy.OrgID)

	// one person no longer makes the root
	rootKey := &privpb.RegisterIssuerRequest{
		Label:   ceremonyRootLabel,
		Type:    pb.AuthorityType_Root,
		Subject: &pb.X509Subject{CommonName: "Ceremony Root"},
		Profile: ceremonyRootProfile,
	}
	_, err = svc.RegisterIssuer(admin, rootKey)
	requireStatus(t, err, codes.FailedPrecondition, "a ceremony with 2 approvals is required")

	c, err := svc.CreateCeremony(admin, &privpb.CreateCeremonyRequest{
		Description: "the root of the org",
		IssuerKey:   rootKey,
	})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Pending, c.Status)
	assert.Equal(t, uint32(2), c.Required)
	assert.Equal(t, "CN=Ceremony Root", c.Preview.Subject)
	require.Len(t, c.Approvals, 1)
	assert.Empty(t, rootKey.OrgID, "the request of the caller is not changed")

	// the one who asked counts once, a Viewer approves nothing, and what is
	// approved is the stored request
	_, err = svc.ApproveCeremony(admin, &privpb.ApproveCeremonyRequest{ID: c.ID, Digest: c.Digest})
	requireStatus(t, err, codes.AlreadyExists, "the caller has already decided about the ceremony: a person counts once")
	_, err = svc.ApproveCeremony(viewer, &privpb.ApproveCeremonyRequest{ID: c.ID, Digest: c.Digest})
	requireStatus(t, err, codes.PermissionDenied, "access denied")
	// another digest: the last character of the stored one is replaced by
	// one that it is not, whatever the digest is
	last := len(c.Digest) - 1
	otherDigest := c.Digest[:last] + "0"
	if c.Digest[last] == '0' {
		otherDigest = c.Digest[:last] + "1"
	}
	_, err = svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{ID: c.ID, Digest: otherDigest})
	require.Error(t, err)
	_, err = svc.ExecuteCeremony(admin, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	requireStatus(t, err, codes.FailedPrecondition, "the ceremony is Pending: 2 approvals are required")

	approved, err := svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{
		ID:      c.ID,
		Digest:  c.Digest,
		Comment: "compared on a call",
	})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Approved, approved.Status)
	require.Len(t, approved.Approvals, 2)
	assert.Equal(t, c.Digest, approved.Approvals[1].Digest)

	// the calls that execute it at once make one root
	var wg sync.WaitGroup
	results := make([]*pb.ExecuteCeremonyResponse, ceremonyExecutors)
	errs := make([]error, ceremonyExecutors)
	start := make(chan struct{})
	callers := []context.Context{admin, owner}
	for i := range ceremonyExecutors {
		wg.Go(func() {
			<-start
			results[i], errs[i] = svc.ExecuteCeremony(callers[i%len(callers)], &privpb.ExecuteCeremonyRequest{ID: c.ID})
		})
	}
	close(start)
	wg.Wait()
	var root *pb.Issuer
	for i, err := range errs {
		if err != nil {
			continue
		}
		require.Nil(t, root, "one execution runs")
		root = results[i].Issuer
		assert.Equal(t, pb.CeremonyStatus_Executed, results[i].Ceremony.Status)
		assert.Equal(t, root.ID, results[i].Ceremony.RefID)
	}
	require.NotNil(t, root, "%v", errs)
	t.Cleanup(func() { _, _ = provider.DeleteIssuer(ctx, org.ID.UInt64(), mustID(t, root.ID)) })
	t.Cleanup(func() {
		roots, err := svc.ListRoots(admin, &privpb.ListRootsRequest{})
		if err == nil {
			for _, r := range roots.Roots {
				_, _ = provider.DeleteRoot(ctx, org.ID.UInt64(), mustID(t, r.ID))
			}
		}
	})
	assert.Equal(t, pb.IssuerStatus_Active, root.Status)
	issuers, err := svc.ListIssuers(viewer, &privpb.ListIssuersRequest{})
	require.NoError(t, err)
	require.Len(t, issuers.Issuers, 1)
	assert.Equal(t, root.ID, issuers.Issuers[0].ID)

	// the record
	got, err := svc.GetCeremony(viewer, &privpb.GetCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Executed, got.Status)
	assert.Equal(t, root.ID, got.RefID)
	assert.Equal(t, c.Digest, got.Digest)
	assert.NotEmpty(t, got.ExecutedBy)
	assert.Len(t, got.Approvals, 2)
	assert.JSONEq(t, c.Request, got.Request)
	list, err := svc.ListCeremonies(viewer, &privpb.ListCeremoniesRequest{Type: pb.CeremonyType_IssuerKey})
	require.NoError(t, err)
	require.Len(t, list.Ceremonies, 1)
	assert.Equal(t, c.ID, list.Ceremonies[0].ID)
	assert.Len(t, list.Ceremonies[0].Approvals, 2)
	assert.Empty(t, list.Ceremonies[0].Request)
	_, err = svc.ExecuteCeremony(admin, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	requireStatus(t, err, codes.FailedPrecondition, "the ceremony is Executed: it is not executed")

	// the ceremony of another org does not exist
	strangerUser := login("Ceremony Stranger")
	otherOrg, err := provider.RegisterOrg(ctx, &model.Org{Name: "Ceremony Other Org"}, strangerUser.ID.UInt64())
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = provider.DeleteOrg(ctx, otherOrg.ID.UInt64()) })
	stranger := memberCtx(strangerUser, otherOrg.ID.String())
	_, err = svc.GetCeremony(stranger, &privpb.GetCeremonyRequest{ID: c.ID})
	requireStatus(t, err, codes.NotFound, "ceremony not found")
	list, err = svc.ListCeremonies(stranger, &privpb.ListCeremoniesRequest{})
	require.NoError(t, err)
	assert.Empty(t, list.Ceremonies)

	// the policy is under itself: it is lowered by a ceremony, which the
	// Owner asks for and executes
	_, err = svc.SetPolicy(owner, &privpb.SetPolicyRequest{Approvals: 1})
	requireStatus(t, err, codes.FailedPrecondition, "a ceremony with 2 approvals is required")
	change, err := svc.CreateCeremony(owner, &privpb.CreateCeremonyRequest{
		PolicyChange: &privpb.SetPolicyRequest{Approvals: 1},
	})
	require.NoError(t, err)
	rejected, err := svc.RejectCeremony(security, &privpb.RejectCeremonyRequest{ID: change.ID, Comment: "not yet"})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Rejected, rejected.Status)
	change, err = svc.CreateCeremony(owner, &privpb.CreateCeremonyRequest{
		PolicyChange: &privpb.SetPolicyRequest{Approvals: 1},
	})
	require.NoError(t, err)
	_, err = svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{ID: change.ID, Digest: change.Digest})
	require.NoError(t, err)
	done, err := svc.ExecuteCeremony(owner, &privpb.ExecuteCeremonyRequest{ID: change.ID})
	require.NoError(t, err)
	require.NotNil(t, done.Policy)
	assert.Equal(t, uint32(1), done.Policy.Approvals)
	assert.Equal(t, "24h0m0s", done.Policy.CeremonyTTL)

	// with one approval the key of the root is one person's to destroy
	_, err = svc.UpdateIssuer(admin, &privpb.UpdateIssuerRequest{ID: root.ID, Status: pb.IssuerStatus_Archived})
	require.NoError(t, err)
	destroyed, err := svc.UpdateIssuer(admin, &privpb.UpdateIssuerRequest{ID: root.ID, Status: pb.IssuerStatus_Destroyed})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Destroyed, destroyed.Status)

	// the events of the approvals are the audit record of the org; they
	// are written in the background
	want := map[pb.EventType_Enum]int{
		pb.EventType_CeremonyCreated:  3,
		pb.EventType_CeremonyApproved: 2,
		pb.EventType_CeremonyRejected: 1,
		pb.EventType_CeremonyExecuted: 2,
		pb.EventType_PolicyChanged:    2,
	}
	have := map[pb.EventType_Enum]int{}
	require.Eventually(t, func() bool {
		events, err := provider.ListEvents(ctx, &query.ListEventsRequest{
			OrgID: org.ID.UInt64(),
			Limit: xdb.DefaultPageSize,
		})
		if err != nil {
			return false
		}
		clear(have)
		for _, evt := range events.Rows {
			if _, ok := want[evt.Type]; ok {
				have[evt.Type]++
			}
		}
		return maps.Equal(want, have)
	}, eventsWait, eventsTick, "%v", have)
}
