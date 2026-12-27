package backend

import (
	"context"
	"encoding/json"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// The profile the roots of the ceremony tests sign themselves with
const ceremonyRootProfile = "SELF"

// rootKey returns the operation of a ceremony that makes a root of the org
func rootKey(label string) *privpb.RegisterIssuerRequest {
	return &privpb.RegisterIssuerRequest{
		Label:   label,
		Type:    pb.AuthorityType_Root,
		Subject: &pb.X509Subject{CommonName: label + " Root"},
		Profile: ceremonyRootProfile,
	}
}

// newCeremonyCA returns the CA of the tests with the profile of its roots
func newCeremonyCA(t *testing.T, ctrl *gomock.Controller) (*testCA, *Service) {
	t.Helper()
	tca := newTestCA(t, ctrl)
	tca.addProfile(testOrgID(), xdb.ID(0), rootProfileDef(ceremonyRootProfile))
	return tca, tca.service()
}

// frozen returns the request a ceremony shows, parsed
func frozen(t *testing.T, c *pb.Ceremony) map[string]any {
	t.Helper()
	var res map[string]any
	require.NoError(t, json.Unmarshal([]byte(c.Request), &res))
	return res
}

// principals returns who decided about the ceremony, in order
func principals(c *pb.Ceremony) []string {
	res := make([]string, len(c.Approvals))
	for i, a := range c.Approvals {
		res[i] = a.Principal + ":" + a.Decision.String()
	}
	return res
}

func TestService_Ceremony_OneApproval(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca, svc := newCeremonyCA(t, ctrl)
	ctx := testCtx(orgAdminUser, "1")

	// with the default policy the one who asks is the approval: the
	// ceremony is the record of what is about to be made
	c, err := svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{
		Description: "the root of the org",
		IssuerKey:   rootKey("R2"),
	})
	require.NoError(t, err)
	assert.Equal(t, "1", c.OrgID)
	assert.Empty(t, c.ProjectID)
	assert.Equal(t, pb.CeremonyType_IssuerKey, c.Type)
	assert.Equal(t, pb.CeremonyStatus_Approved, c.Status)
	assert.Equal(t, "R2", c.Label, "the label of the issuer names the ceremony")
	assert.Equal(t, "the root of the org", c.Description)
	assert.Equal(t, uint32(1), c.Required)
	assert.Equal(t, orgAdminUser, c.RequestedBy)
	assert.Equal(t, testCallerEmail, c.Requester)
	assert.Len(t, c.Digest, 64)
	assert.NotEmpty(t, c.ExpiresAt)
	assert.Empty(t, c.ExecutedAt)
	assert.Empty(t, c.RefID)
	assert.Equal(t, []string{"user:42:Approved"}, principals(c))
	assert.Equal(t, c.Digest, c.Approvals[0].Digest)
	assert.Equal(t, testCallerEmail, c.Approvals[0].Email)

	// the request is frozen with the org of the caller
	req := frozen(t, c)
	assert.Equal(t, "1", req["OrgID"])
	assert.Equal(t, "R2", req["Label"])
	assert.InDelta(t, float64(pb.AuthorityType_Root), req["Type"], 0, "the JSON of the API: enums by number")
	stored := tca.ceremonies.row(c.ID)
	assert.Equal(t, model.CeremonyDigest(stored.Request), c.Digest)

	// the preview is the certificate the root would sign for itself
	p := c.Preview
	require.NotNil(t, p)
	assert.Equal(t, "CN=R2 Root", p.Subject)
	assert.Equal(t, "CN=R2 Root", p.Issuer)
	assert.True(t, p.IsCA)
	assert.Equal(t, int32(-1), p.PathLen)
	assert.Equal(t, []string{"cert sign", "crl sign"}, p.KeyUsages)
	assert.Equal(t, "ECDSA 256", p.KeyAlgorithm)
	assert.Equal(t, "R2", p.IssuerLabel)
	assert.Empty(t, p.IssuerID, "the issuer does not exist yet")
	assert.Equal(t, ceremonyRootProfile, p.Profile)
	assert.Equal(t, core.SoftwareKeyProvider, p.KeyProvider)
	assert.Empty(t, p.Sha256)
	assert.Empty(t, p.SignerID)

	// nothing was made
	_, err = tca.rows.findIssuer(ctx, 1, 0, "R2")
	assert.True(t, xdb.IsNotFoundError(err))
	assert.Equal(t, 1, tca.events.count(pb.EventType_CeremonyCreated))
	assert.Zero(t, tca.events.count(pb.EventType_IssuerRegistered))
	evt := tca.events.last(pb.EventType_CeremonyCreated)
	assert.Equal(t, rowID(t, c.ID), evt.ReferenceID.UInt64())
	assert.Equal(t, `ceremony "R2" of type IssuerKey created with the request `+c.Digest+`: 1 approvals required`, evt.Description.String())

	// the execution makes the key and the root
	storeRootIssuer(tca, func(m *model.Issuer, anchor *model.RootCertificate) {
		assert.Equal(t, "R2", m.Label)
		assert.Equal(t, pb.IssuerStatus_Active, m.Status)
		assert.Equal(t, m.Skid, anchor.Skid)
	})
	done, err := svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	require.NotNil(t, done.Issuer)
	assert.Equal(t, "R2", done.Issuer.Label)
	assert.Equal(t, pb.IssuerStatus_Active, done.Issuer.Status)
	assert.Nil(t, done.IssuerCertificate)
	assert.Nil(t, done.Policy)
	assert.Equal(t, pb.CeremonyStatus_Executed, done.Ceremony.Status)
	assert.Equal(t, done.Issuer.ID, done.Ceremony.RefID)
	assert.Equal(t, testCallerEmail, done.Ceremony.ExecutedBy)
	assert.NotEmpty(t, done.Ceremony.ExecutedAt)
	assert.Empty(t, done.Ceremony.Error)
	assert.Equal(t, c.Digest, done.Ceremony.Digest)
	assert.Equal(t, 1, tca.events.count(pb.EventType_IssuerRegistered))
	evt = tca.events.last(pb.EventType_CeremonyExecuted)
	require.NotNil(t, evt)
	assert.Equal(t, `ceremony "R2" with the request `+c.Digest+` executed`, evt.Description.String())
	assert.True(t, tca.ceremonies.row(c.ID).LockedUntil.IsZero(), "the lease is released")

	// a ceremony runs once
	_, err = svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "conflict: the ceremony is Executed: it is not executed")
	_, err = svc.CancelCeremony(ctx, &privpb.CancelCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "conflict: the ceremony is Executed: it is not canceled")
	_, err = svc.ApproveCeremony(testCtx(orgSecurityUser, "1"), &privpb.ApproveCeremonyRequest{ID: c.ID, Digest: c.Digest})
	assert.EqualError(t, err, "conflict: the ceremony is Executed: it takes no decision")
}

func TestService_CreateCeremony_Request(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca, svc := newCeremonyCA(t, ctrl)
	ctx := testCtx(orgAdminUser, "1")
	refused := func(req *privpb.CreateCeremonyRequest, exp string) {
		t.Helper()
		_, err := svc.CreateCeremony(ctx, req)
		assert.EqualError(t, err, exp)
	}

	refused(nil, "bad_request: missing request")
	_, err := tca.noCA().CreateCeremony(ctx, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R2")})
	assert.EqualError(t, err, "unavailable: CA is not configured")
	refused(&privpb.CreateCeremonyRequest{
		Label:     strings.Repeat("l", model.MaxLenForLabel+1),
		IssuerKey: rootKey("R2"),
	}, "bad_request: invalid label length")
	refused(&privpb.CreateCeremonyRequest{
		Description: strings.Repeat("d", model.MaxLenForDescription+1),
		IssuerKey:   rootKey("R2"),
	}, "bad_request: invalid description length")
	_, err = svc.CreateCeremony(testCtx(orgAdminUser, ""), &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R2")})
	assert.EqualError(t, err, "forbidden: org not selected")
	refused(&privpb.CreateCeremonyRequest{ProjectID: "301", IssuerKey: rootKey("R2")}, "not_found: project not found")

	// exactly one operation
	refused(&privpb.CreateCeremonyRequest{}, "bad_request: one operation is required")
	refused(&privpb.CreateCeremonyRequest{
		IssuerKey:    rootKey("R2"),
		PolicyChange: &privpb.SetPolicyRequest{Approvals: 1},
	}, "bad_request: one operation is required")

	// a ceremony stores its request: no private key goes into it
	refused(&privpb.CreateCeremonyRequest{
		IssuerImport: &privpb.ImportIssuerRequest{
			Label:       "BYO",
			Type:        pb.AuthorityType_Root,
			Certificate: tca.root.Pem,
			KeyPem:      "-----BEGIN PRIVATE KEY-----",
		},
	}, "bad_request: a ceremony takes no private key: the key is imported by its URI in a key provider")
	// the settings and the archival of an issuer are no ceremony
	refused(&privpb.CreateCeremonyRequest{
		IssuerDestruction: &privpb.UpdateIssuerRequest{ID: tca.issuer.ID.String(), Status: pb.IssuerStatus_Archived},
	}, "bad_request: a destruction sets the status Destroyed and nothing else")
	refused(&privpb.CreateCeremonyRequest{
		IssuerDestruction: &privpb.UpdateIssuerRequest{
			ID:     tca.issuer.ID.String(),
			Status: pb.IssuerStatus_Destroyed,
			Config: &pb.IssuerConfig{},
		},
	}, "bad_request: a destruction sets the status Destroyed and nothing else")

	// the operation is checked as its direct call is: what cannot run is
	// not asked to be approved
	op := rootKey("R2")
	op.Label = ""
	refused(&privpb.CreateCeremonyRequest{IssuerKey: op}, "bad_request: missing label")
	op = rootKey("R2")
	op.Profile = "nope"
	refused(&privpb.CreateCeremonyRequest{IssuerKey: op}, "not_found: profile not found: nope")
	refused(&privpb.CreateCeremonyRequest{IssuerKey: rootKey(testRootLabel)}, "conflict: issuer label is already registered: ROOT: ReplaceID "+tca.root.ID.String()+" replaces its active issuer")
	refused(&privpb.CreateCeremonyRequest{
		IssuerDestruction: &privpb.UpdateIssuerRequest{ID: tca.issuer.ID.String(), Status: pb.IssuerStatus_Destroyed},
	}, "conflict: issuer status Active cannot change to Destroyed")
	refused(&privpb.CreateCeremonyRequest{
		IssuerActivation: &privpb.ActivateIssuerRequest{ID: tca.issuer.ID.String(), Certificate: tca.issuer.Pem},
	}, "conflict: issuer is not pending")
	assert.Zero(t, tca.events.count(pb.EventType_CeremonyCreated))

	// the org of the operation is the org of the caller, whatever the
	// operation says
	op = rootKey("R2")
	op.OrgID = "2"
	c, err := svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{OrgID: "1", IssuerKey: op})
	require.NoError(t, err)
	assert.Equal(t, "1", c.OrgID)
	assert.Equal(t, "1", frozen(t, c)["OrgID"])
	assert.Equal(t, "2", op.OrgID, "the request of the caller is not changed")

	// the project of the operation is the project of the ceremony
	op = rootKey("R3")
	op.ProjectID = "202"
	refused(&privpb.CreateCeremonyRequest{ProjectID: "201", IssuerKey: op},
		"bad_request: the operation names another project than the ceremony")
	refused(&privpb.CreateCeremonyRequest{IssuerKey: op},
		"bad_request: the operation names another project than the ceremony")
	tca.addProfile(testOrgID(), xdb.NewID(201), rootProfileDef(ceremonyRootProfile))
	c, err = svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{
		ProjectID: "201",
		Label:     " the root of a project ",
		IssuerKey: rootKey("R3"),
	})
	require.NoError(t, err)
	assert.Equal(t, "201", c.ProjectID)
	assert.Equal(t, "the root of a project", c.Label)
	assert.Equal(t, "201", frozen(t, c)["ProjectID"])
}

func TestService_Ceremony_Approvals(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca, svc := newCeremonyCA(t, ctrl)
	admin := testCtx(orgAdminUser, "1")
	security := testCtx(orgSecurityUser, "1")
	tca.ceremonies.policy(testOrgID(), xdb.ID(0), 3)

	// one person no longer makes a root
	_, err := svc.RegisterIssuer(admin, rootKey("R2"))
	assert.EqualError(t, err, "conflict: a ceremony with 3 approvals is required")
	_, err = svc.RegisterIssuer(serviceCtx("trustyca-ra"), &privpb.RegisterIssuerRequest{OrgID: "9"})
	assert.EqualError(t, err, "bad_request: missing label")

	c, err := svc.CreateCeremony(admin, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R2")})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Pending, c.Status)
	assert.Equal(t, uint32(3), c.Required)
	assert.Equal(t, []string{"user:42:Approved"}, principals(c))
	id := c.ID

	// a ceremony that waits for approvals is not executed
	_, err = svc.ExecuteCeremony(admin, &privpb.ExecuteCeremonyRequest{ID: id})
	assert.EqualError(t, err, "conflict: the ceremony is Pending: 3 approvals are required")

	// the request
	_, err = svc.ApproveCeremony(security, nil)
	assert.EqualError(t, err, "bad_request: missing request")
	_, err = svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{ID: id})
	assert.EqualError(t, err, "bad_request: missing digest")
	_, err = svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{Digest: c.Digest})
	assert.EqualError(t, err, "bad_request: missing ceremony ID")
	_, err = svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{ID: "x", Digest: c.Digest})
	assert.EqualError(t, err, "bad_request: invalid ceremony ID")
	_, err = svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{ID: "777", Digest: c.Digest})
	assert.EqualError(t, err, "not_found: ceremony not found")
	_, err = svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{
		ID:      id,
		Digest:  c.Digest,
		Comment: strings.Repeat("c", model.MaxLenForDescription+1),
	})
	assert.EqualError(t, err, "bad_request: invalid comment length")

	// what is approved is the stored request, by its digest
	_, err = svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{ID: id, Digest: strings.Repeat("0", 64)})
	assert.EqualError(t, err, "bad_request: the digest is not the digest of the request of the ceremony: it is not what is stored that is approved")

	// the one who asked counts once
	_, err = svc.ApproveCeremony(admin, &privpb.ApproveCeremonyRequest{ID: id, Digest: c.Digest})
	assert.EqualError(t, err, "conflict: the caller has already decided about the ceremony: a person counts once")

	// who approves: Security and the roles above it, at the scope
	_, err = svc.ApproveCeremony(testCtx(orgUserUser, "1"), &privpb.ApproveCeremonyRequest{ID: id, Digest: c.Digest})
	assert.EqualError(t, err, "forbidden: access denied")
	_, err = svc.ApproveCeremony(testCtx(projectAdminUser, "1"), &privpb.ApproveCeremonyRequest{ID: id, Digest: c.Digest})
	assert.EqualError(t, err, "forbidden: access denied", "an Admin of a project approves nothing of the org")
	_, err = svc.ApproveCeremony(testCtx(strangerUser, "1"), &privpb.ApproveCeremonyRequest{ID: id, Digest: c.Digest})
	assert.EqualError(t, err, "not_found: ceremony not found")
	_, err = svc.ApproveCeremony(testCtx(orgSecurityUser, "2"), &privpb.ApproveCeremonyRequest{ID: id, Digest: c.Digest})
	assert.EqualError(t, err, "not_found: ceremony not found", "a ceremony of another org does not exist")
	_, err = svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{ID: id, ProjectID: "201", Digest: c.Digest})
	assert.EqualError(t, err, "not_found: ceremony not found", "nor in a project it is not of")

	// the second approval: the digest as people read it, with a comment
	spaced := strings.ToUpper(c.Digest[:32]) + " " + c.Digest[32:]
	c, err = svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{ID: id, Digest: spaced, Comment: "compared on a call"})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Pending, c.Status)
	assert.Equal(t, []string{"user:42:Approved", "user:44:Approved"}, principals(c))
	assert.Equal(t, "compared on a call", c.Approvals[1].Comment)
	_, err = svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{ID: id, Digest: c.Digest})
	assert.EqualError(t, err, "conflict: the caller has already decided about the ceremony: a person counts once")
	assert.Equal(t, 1, tca.events.count(pb.EventType_CeremonyApproved))

	// the third makes it Approved
	c, err = svc.ApproveCeremony(testCtx(orgOwnerUser, "1"), &privpb.ApproveCeremonyRequest{ID: id, Digest: c.Digest})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Approved, c.Status)
	assert.Len(t, c.Approvals, 3)
	evt := tca.events.last(pb.EventType_CeremonyApproved)
	require.NotNil(t, evt)
	assert.Equal(t, `ceremony "R2" with the request `+c.Digest+`: Approved, the ceremony is Approved`, evt.Description.String())
	_, err = svc.ApproveCeremony(testCtx(orgAdmin2User, "1"), &privpb.ApproveCeremonyRequest{ID: id, Digest: c.Digest})
	assert.EqualError(t, err, "conflict: the ceremony is Approved: it takes no decision")

	// who executes: an Admin, not the Security officer who approved
	_, err = svc.ExecuteCeremony(security, &privpb.ExecuteCeremonyRequest{ID: id})
	assert.EqualError(t, err, "forbidden: access denied")
	storeRootIssuer(tca, nil)
	done, err := svc.ExecuteCeremony(testCtx(orgAdmin2User, "1"), &privpb.ExecuteCeremonyRequest{ID: id})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Executed, done.Ceremony.Status)
	assert.Equal(t, "R2", done.Issuer.Label)

	// the record keeps who approved what
	got, err := svc.GetCeremony(testCtx(orgUserUser, "1"), &privpb.GetCeremonyRequest{ID: id})
	require.NoError(t, err)
	assert.Equal(t, []string{"user:42:Approved", "user:44:Approved", "user:41:Approved"}, principals(got))
	assert.Equal(t, done.Issuer.ID, got.RefID)
	assert.NotEmpty(t, got.Request)
}

func TestService_Ceremony_PolicyRaised(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca, svc := newCeremonyCA(t, ctrl)
	ctx := testCtx(orgAdminUser, "1")

	// approved by one person while one was enough
	c, err := svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R2")})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Approved, c.Status)

	// the policy in force is the one of the moment of the act
	tca.ceremonies.policy(testOrgID(), xdb.ID(0), 2)
	_, err = svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "conflict: the policy of the scope now asks for 2 approvals and the ceremony has 1: cancel it and create it again")
	assert.Zero(t, tca.events.count(pb.EventType_IssuerRegistered))

	// the policy of a project is the one of its ceremonies
	tca.addProfile(testOrgID(), xdb.NewID(201), rootProfileDef(ceremonyRootProfile))
	tca.ceremonies.policy(testOrgID(), xdb.NewID(201), 1)
	c, err = svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{ProjectID: "201", IssuerKey: rootKey("R3")})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Approved, c.Status)
	assert.Equal(t, uint32(1), c.Required)
	storeRootIssuer(tca, nil)
	_, err = svc.RegisterIssuer(ctx, &privpb.RegisterIssuerRequest{
		ProjectID: "201",
		Label:     "R4",
		Type:      pb.AuthorityType_Root,
		Subject:   &pb.X509Subject{CommonName: "R4 Root"},
		Profile:   ceremonyRootProfile,
	})
	require.NoError(t, err, "and of its direct calls")
}

func TestService_Ceremony_Reject(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca, svc := newCeremonyCA(t, ctrl)
	admin := testCtx(orgAdminUser, "1")
	security := testCtx(orgSecurityUser, "1")
	tca.ceremonies.policy(testOrgID(), xdb.ID(0), 3)

	c, err := svc.CreateCeremony(admin, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R2")})
	require.NoError(t, err)
	c, err = svc.ApproveCeremony(testCtx(orgOwnerUser, "1"), &privpb.ApproveCeremonyRequest{ID: c.ID, Digest: c.Digest})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Pending, c.Status)

	_, err = svc.RejectCeremony(security, nil)
	assert.EqualError(t, err, "bad_request: missing request")
	_, err = svc.RejectCeremony(testCtx(orgUserUser, "1"), &privpb.RejectCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "forbidden: access denied")

	// one refusal ends the ceremony, whatever approvals it had
	c, err = svc.RejectCeremony(security, &privpb.RejectCeremonyRequest{ID: c.ID, Comment: "not the subject we agreed"})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Rejected, c.Status)
	assert.Equal(t, []string{"user:42:Approved", "user:41:Approved", "user:44:Rejected"}, principals(c))
	assert.Equal(t, "not the subject we agreed", c.Approvals[2].Comment)
	evt := tca.events.last(pb.EventType_CeremonyRejected)
	require.NotNil(t, evt)
	assert.Equal(t, `ceremony "R2" with the request `+c.Digest+`: Rejected, the ceremony is Rejected`, evt.Description.String())

	_, err = svc.ApproveCeremony(testCtx(orgAdmin2User, "1"), &privpb.ApproveCeremonyRequest{ID: c.ID, Digest: c.Digest})
	assert.EqualError(t, err, "conflict: the ceremony is Rejected: it takes no decision")
	_, err = svc.ExecuteCeremony(admin, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "conflict: the ceremony is Rejected: it is not executed")
	_, err = svc.CancelCeremony(admin, &privpb.CancelCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "conflict: the ceremony is Rejected: it is not canceled")
}

func TestService_Ceremony_CancelAndExpire(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca, svc := newCeremonyCA(t, ctrl)
	admin := testCtx(orgAdminUser, "1")
	security := testCtx(orgSecurityUser, "1")
	tca.ceremonies.policy(testOrgID(), xdb.ID(0), 2)

	c, err := svc.CreateCeremony(admin, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R2")})
	require.NoError(t, err)

	// who cancels: an Admin
	_, err = svc.CancelCeremony(admin, nil)
	assert.EqualError(t, err, "bad_request: missing request")
	_, err = svc.CancelCeremony(security, &privpb.CancelCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "forbidden: access denied")
	canceled, err := svc.CancelCeremony(testCtx(orgAdmin2User, "1"), &privpb.CancelCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Canceled, canceled.Status)
	assert.Equal(t, 1, tca.events.count(pb.EventType_CeremonyCanceled))
	_, err = svc.CancelCeremony(admin, &privpb.CancelCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "conflict: the ceremony is Canceled: it is not canceled")
	_, err = svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{ID: c.ID, Digest: c.Digest})
	assert.EqualError(t, err, "conflict: the ceremony is Canceled: it takes no decision")

	// a ceremony that is being executed is not canceled
	c, err = svc.CreateCeremony(admin, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R2")})
	require.NoError(t, err)
	c, err = svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{ID: c.ID, Digest: c.Digest})
	require.NoError(t, err)
	claimed, err := tca.ceremonies.claim(admin, &query.ClaimCeremonyRequest{
		ID:    rowID(t, c.ID),
		OrgID: 1,
		From:  ceremonyRunnable,
		Lease: executionLease,
	})
	require.NoError(t, err)
	_, err = svc.CancelCeremony(admin, &privpb.CancelCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "conflict: the ceremony is being executed, or no longer waits")
	_, err = svc.ExecuteCeremony(admin, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "conflict: the ceremony is being executed, or is no longer approved")
	// the lease of an execution that died lapses: the ceremony runs
	tca.ceremonies.change(c.ID, func(m *model.Ceremony) {
		m.LockedUntil = xdb.UTC(claimed.LockedUntil.UTC().Add(-2 * executionLease))
	})
	storeRootIssuer(tca, nil)
	done, err := svc.ExecuteCeremony(admin, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Executed, done.Ceremony.Status)

	// a ceremony that waited past its time is Expired, with its row as it
	// was, and takes no move
	pending, err := svc.CreateCeremony(admin, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R3")})
	require.NoError(t, err)
	approved, err := svc.CreateCeremony(admin, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R4")})
	require.NoError(t, err)
	approved, err = svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{ID: approved.ID, Digest: approved.Digest})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Approved, approved.Status)
	tca.ceremonies.expire(pending.ID)
	tca.ceremonies.expire(approved.ID)
	for _, id := range []string{pending.ID, approved.ID} {
		got, err := svc.GetCeremony(admin, &privpb.GetCeremonyRequest{ID: id})
		require.NoError(t, err)
		assert.Equal(t, pb.CeremonyStatus_Expired, got.Status)
		_, err = svc.ApproveCeremony(testCtx(orgOwnerUser, "1"), &privpb.ApproveCeremonyRequest{ID: id, Digest: got.Digest})
		assert.EqualError(t, err, "conflict: the ceremony is Expired: it takes no decision")
		_, err = svc.RejectCeremony(testCtx(orgOwnerUser, "1"), &privpb.RejectCeremonyRequest{ID: id})
		assert.EqualError(t, err, "conflict: the ceremony is Expired: it takes no decision")
		_, err = svc.ExecuteCeremony(admin, &privpb.ExecuteCeremonyRequest{ID: id})
		assert.EqualError(t, err, "conflict: the ceremony is Expired: it is not executed")
		_, err = svc.CancelCeremony(admin, &privpb.CancelCeremonyRequest{ID: id})
		assert.EqualError(t, err, "conflict: the ceremony is Expired: it is not canceled")
	}
	assert.Equal(t, pb.CeremonyStatus_Pending, tca.ceremonies.row(pending.ID).Status)
	assert.Equal(t, pb.CeremonyStatus_Approved, tca.ceremonies.row(approved.ID).Status)
}

func TestService_Ceremony_Callers(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca, svc := newCeremonyCA(t, ctrl)
	tca.orgsdb.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil).AnyTimes()
	tca.ceremonies.policy(testOrgID(), xdb.ID(0), 2)
	const noPerson = "forbidden: a ceremony is moved by a person: the caller has no user"

	// a ceremony is moved by people: a service without a user and an API
	// key create, approve and execute nothing
	ra := serviceCtx("trustyca-ra")
	key := apiKeyScopedCtx("1", "", "ca:read", "ca:write")
	for _, ctx := range []context.Context{ra, key} {
		_, err := svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{OrgID: "1", IssuerKey: rootKey("R2")})
		assert.EqualError(t, err, noPerson)
	}
	assert.Zero(t, tca.events.count(pb.EventType_CeremonyCreated))

	c, err := svc.CreateCeremony(testCtx(orgAdminUser, "1"), &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R2")})
	require.NoError(t, err)
	for _, ctx := range []context.Context{ra, key} {
		_, err = svc.ApproveCeremony(ctx, &privpb.ApproveCeremonyRequest{OrgID: "1", ID: c.ID, Digest: c.Digest})
		assert.EqualError(t, err, noPerson)
		_, err = svc.RejectCeremony(ctx, &privpb.RejectCeremonyRequest{OrgID: "1", ID: c.ID})
		assert.EqualError(t, err, noPerson)
		_, err = svc.CancelCeremony(ctx, &privpb.CancelCeremonyRequest{OrgID: "1", ID: c.ID})
		assert.EqualError(t, err, noPerson)
		_, err = svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{OrgID: "1", ID: c.ID})
		assert.EqualError(t, err, noPerson)
	}
	// they read the record
	got, err := svc.GetCeremony(ra, &privpb.GetCeremonyRequest{OrgID: "1", ID: c.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Pending, got.Status)
	assert.Len(t, got.Approvals, 1)

	// the operator is a person: it names the org and counts once
	operator := operatorCtx("9")
	_, err = svc.ApproveCeremony(operator, &privpb.ApproveCeremonyRequest{ID: c.ID, Digest: c.Digest})
	assert.EqualError(t, err, "bad_request: org ID is required")
	c, err = svc.ApproveCeremony(operator, &privpb.ApproveCeremonyRequest{OrgID: "1", ID: c.ID, Digest: c.Digest})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Approved, c.Status)
	assert.Equal(t, []string{"user:42:Approved", "user:7:Approved"}, principals(c))
	assert.Equal(t, "operator@trustyca.io", c.Approvals[1].Email)

	// and makes its own ceremonies in the org it names
	own, err := svc.CreateCeremony(operator, &privpb.CreateCeremonyRequest{OrgID: "1", IssuerKey: rootKey("R3")})
	require.NoError(t, err)
	assert.Equal(t, "1", own.OrgID)
	assert.Equal(t, "7", own.RequestedBy)
	assert.Equal(t, pb.CeremonyStatus_Pending, own.Status)
	_, err = svc.ApproveCeremony(operator, &privpb.ApproveCeremonyRequest{OrgID: "1", ID: own.ID, Digest: own.Digest})
	assert.EqualError(t, err, "conflict: the caller has already decided about the ceremony: a person counts once")
}

func TestService_Ceremony_Projects(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca, svc := newCeremonyCA(t, ctrl)
	tca.addProfile(testOrgID(), xdb.NewID(201), rootProfileDef(ceremonyRootProfile))
	tca.ceremonies.policy(testOrgID(), xdb.NewID(201), 2)
	projectAdmin := testCtx(projectAdminUser, "1")
	orgAdmin := testCtx(orgAdminUser, "1")

	// the Admin of a project runs the ceremonies of the project
	c, err := svc.CreateCeremony(projectAdmin, &privpb.CreateCeremonyRequest{ProjectID: "201", IssuerKey: rootKey("P1")})
	require.NoError(t, err)
	assert.Equal(t, "201", c.ProjectID)
	assert.Equal(t, pb.CeremonyStatus_Pending, c.Status)
	assert.Equal(t, uint32(2), c.Required, "the policy of the project")

	// the Viewer of the project reads it and decides nothing
	viewer := testCtx(projectViewerUser, "1")
	got, err := svc.GetCeremony(viewer, &privpb.GetCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	assert.Equal(t, c.Digest, got.Digest)
	_, err = svc.ApproveCeremony(viewer, &privpb.ApproveCeremonyRequest{ID: c.ID, Digest: c.Digest})
	assert.EqualError(t, err, "forbidden: access denied")
	_, err = svc.GetCeremony(viewer, &privpb.GetCeremonyRequest{ID: c.ID, ProjectID: "202"})
	assert.EqualError(t, err, "not_found: ceremony not found")
	_, err = svc.GetCeremony(orgAdmin, &privpb.GetCeremonyRequest{ID: c.ID, ProjectID: "202"})
	assert.EqualError(t, err, "not_found: ceremony not found", "a ceremony is of its project")

	// an org-wide ceremony is not the project Admin's to move
	orgWide, err := svc.CreateCeremony(orgAdmin, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("O1")})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Approved, orgWide.Status, "the org has the default policy")
	_, err = svc.ExecuteCeremony(projectAdmin, &privpb.ExecuteCeremonyRequest{ID: orgWide.ID})
	assert.EqualError(t, err, "forbidden: access denied")
	_, err = svc.CancelCeremony(projectAdmin, &privpb.CancelCeremonyRequest{ID: orgWide.ID})
	assert.EqualError(t, err, "forbidden: access denied")

	// an org-wide role approves in the project
	c, err = svc.ApproveCeremony(testCtx(orgSecurityUser, "1"), &privpb.ApproveCeremonyRequest{ID: c.ID, ProjectID: "201", Digest: c.Digest})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Approved, c.Status)
	storeRootIssuer(tca, func(m *model.Issuer, _ *model.RootCertificate) {
		assert.Equal(t, uint64(201), m.ProjectID.UInt64())
	})
	done, err := svc.ExecuteCeremony(projectAdmin, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	assert.Equal(t, "201", done.Issuer.ProjectID)

	// the lists
	_, err = svc.ListCeremonies(orgAdmin, nil)
	assert.EqualError(t, err, "bad_request: missing request")
	_, err = svc.ListCeremonies(orgAdmin, &privpb.ListCeremoniesRequest{ProjectID: "301"})
	assert.EqualError(t, err, "not_found: project not found")
	_, err = svc.ListCeremonies(orgAdmin, &privpb.ListCeremoniesRequest{Cursor: "!"})
	assert.Error(t, err)
	list, err := svc.ListCeremonies(orgAdmin, &privpb.ListCeremoniesRequest{})
	require.NoError(t, err)
	require.Len(t, list.Ceremonies, 2)
	assert.Equal(t, orgWide.ID, list.Ceremonies[0].ID, "newest first")
	assert.Equal(t, c.ID, list.Ceremonies[1].ID)
	assert.Empty(t, list.Ceremonies[1].Request, "a list has no requests")
	assert.Equal(t, []string{"user:78:Approved", "user:44:Approved"}, principals(list.Ceremonies[1]))
	assert.Equal(t, []string{"user:42:Approved"}, principals(list.Ceremonies[0]))
	assert.NotNil(t, list.Ceremonies[1].Preview)
	operator := operatorCtx("2")
	across, err := svc.ListCeremonies(operator, &privpb.ListCeremoniesRequest{})
	require.NoError(t, err)
	require.Len(t, across.Ceremonies, 2)
	assert.Equal(t, "1", across.Ceremonies[1].OrgID)
	assert.Equal(t, principals(list.Ceremonies[1]), principals(across.Ceremonies[1]))
	assert.Empty(t, across.Ceremonies[1].Request)
	_, err = svc.ListCeremonies(operator, &privpb.ListCeremoniesRequest{ProjectID: "201"})
	assert.EqualError(t, err, "bad_request: org ID is required with a project ID")

	list, err = svc.ListCeremonies(orgAdmin, &privpb.ListCeremoniesRequest{ProjectID: "201"})
	require.NoError(t, err)
	require.Len(t, list.Ceremonies, 1)
	assert.Equal(t, c.ID, list.Ceremonies[0].ID)
	list, err = svc.ListCeremonies(orgAdmin, &privpb.ListCeremoniesRequest{Status: pb.CeremonyStatus_Executed})
	require.NoError(t, err)
	require.Len(t, list.Ceremonies, 1)
	assert.Equal(t, c.ID, list.Ceremonies[0].ID)
	list, err = svc.ListCeremonies(orgAdmin, &privpb.ListCeremoniesRequest{Type: pb.CeremonyType_PolicyChange})
	require.NoError(t, err)
	assert.Empty(t, list.Ceremonies)
	list, err = svc.ListCeremonies(orgAdmin, &privpb.ListCeremoniesRequest{Limit: 1})
	require.NoError(t, err)
	assert.Len(t, list.Ceremonies, 1)

	// a member of a project lists the org-wide ceremonies and its own
	other, err := svc.CreateCeremony(orgAdmin, &privpb.CreateCeremonyRequest{ProjectID: "202", IssuerKey: rootKeyWithProfile(tca, "S1", 202)})
	require.NoError(t, err)
	list, err = svc.ListCeremonies(viewer, &privpb.ListCeremoniesRequest{})
	require.NoError(t, err)
	ids := make([]string, len(list.Ceremonies))
	for i, row := range list.Ceremonies {
		ids[i] = row.ID
	}
	assert.Equal(t, []string{orgWide.ID, c.ID}, ids)
	assert.NotContains(t, ids, other.ID)
	_, err = svc.GetCeremony(viewer, &privpb.GetCeremonyRequest{ID: other.ID})
	assert.EqualError(t, err, "not_found: ceremony not found")
	list, err = svc.ListCeremonies(testCtx(orgUserUser, "2"), &privpb.ListCeremoniesRequest{})
	require.NoError(t, err)
	assert.Empty(t, list.Ceremonies, "another org has none")
}

// rootKeyWithProfile returns the operation that makes a root of a project,
// after adding the profile of roots to the project
func rootKeyWithProfile(tca *testCA, label string, projectID uint64) *privpb.RegisterIssuerRequest {
	tca.addProfile(testOrgID(), xdb.NewID(projectID), rootProfileDef(ceremonyRootProfile))
	return rootKey(label)
}

func TestService_Ceremony_Tier(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca, svc := newCeremonyCA(t, ctrl)
	admin := testCtx(orgAdminUser, "1")
	security := testCtx(orgSecurityUser, "1")
	tca.ceremonies.policy(testOrgID(), xdb.ID(0), 2)
	approve := func(c *pb.Ceremony) *pb.Ceremony {
		t.Helper()
		res, err := svc.ApproveCeremony(security, &privpb.ApproveCeremonyRequest{ID: c.ID, Digest: c.Digest})
		require.NoError(t, err)
		require.Equal(t, pb.CeremonyStatus_Approved, res.Status)
		return res
	}

	// the key of a subordinate tier: a Pending issuer has no certificate
	// to show, so the preview is its subject and its key
	keyReq := &privpb.RegisterIssuerRequest{
		Label:   "L1",
		Type:    pb.AuthorityType_Intermediate,
		Subject: &pb.X509Subject{CommonName: "Tier L1"},
		KeySpec: &pb.KeySpec{Algo: "ECDSA", Size: 384},
	}
	_, err := svc.RegisterIssuer(admin, keyReq)
	assert.EqualError(t, err, "conflict: a ceremony with 2 approvals is required")
	c, err := svc.CreateCeremony(admin, &privpb.CreateCeremonyRequest{IssuerKey: keyReq})
	require.NoError(t, err)
	assert.Equal(t, "CN=Tier L1", c.Preview.Subject)
	assert.Empty(t, c.Preview.Issuer)
	assert.Equal(t, "ECDSA 384", c.Preview.KeyAlgorithm)
	assert.Equal(t, core.SoftwareKeyProvider, c.Preview.KeyProvider)
	assert.Empty(t, c.Preview.NotAfter)
	approve(c)
	storeIssuer(tca, nil)
	done, err := svc.ExecuteCeremony(admin, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	pending := done.Issuer
	assert.Equal(t, pb.IssuerStatus_Pending, pending.Status)
	require.NotEmpty(t, pending.Csr)
	digest := certutil.SHA256Hex(requestDER(t, pending.Csr))

	// the signing step, by the tier above: here the root of the same org
	tca.addProfile(testOrgID(), xdb.ID(0), caProfileDefWithPathLen("L1CA", testRootLabel, 1))
	signReq := &privpb.SignIssuerCertificateRequest{
		IssuerID:      tca.root.ID.String(),
		Profile:       "L1CA",
		Request:       pending.Csr,
		RequestSha256: digest,
	}
	_, err = svc.SignIssuerCertificate(admin, signReq)
	assert.EqualError(t, err, "conflict: a ceremony with 2 approvals is required")
	wrong := &privpb.SignIssuerCertificateRequest{
		IssuerID:      signReq.IssuerID,
		Profile:       signReq.Profile,
		Request:       signReq.Request,
		RequestSha256: strings.Repeat("0", 64),
	}
	_, err = svc.CreateCeremony(admin, &privpb.CreateCeremonyRequest{IssuerCertificate: wrong})
	assert.EqualError(t, err, "bad_request: the SHA-256 of the request does not match: it is not the request the subordinate CA made")
	c, err = svc.CreateCeremony(admin, &privpb.CreateCeremonyRequest{IssuerCertificate: signReq})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyType_IssuerCertificate, c.Type)
	assert.Equal(t, testRootLabel, c.Label, "the signing issuer names the ceremony")
	p := c.Preview
	assert.Equal(t, "CN=Tier L1", p.Subject)
	assert.Equal(t, "CN=ROOT Root", p.Issuer)
	assert.True(t, p.IsCA)
	assert.Equal(t, int32(1), p.PathLen)
	assert.Equal(t, "ECDSA 384", p.KeyAlgorithm)
	assert.Equal(t, tca.root.ID.String(), p.SignerID)
	assert.Equal(t, testRootLabel, p.SignerLabel)
	assert.Equal(t, "L1CA", p.Profile)
	assert.Equal(t, digest, p.RequestSha256)
	assert.Empty(t, p.IssuerID)
	approve(c)
	var recorded model.Certificate
	storeIssuerCertificate(tca, func(m *model.Certificate, evt *model.Event) {
		recorded = *m
		recorded.ID = xdb.NewID(900)
		assert.Equal(t, "CN=Tier L1", m.Subject)
		assert.Equal(t, pb.EventType_CertificateIssued, evt.Type)
	})
	done, err = svc.ExecuteCeremony(admin, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	require.NotNil(t, done.IssuerCertificate)
	assert.Nil(t, done.Issuer)
	assert.Equal(t, digest, done.IssuerCertificate.RequestSha256)
	assert.Equal(t, "900", done.Ceremony.RefID, "the record of the certificate")
	signed := done.IssuerCertificate

	// A lost reply is recoverable with the same ceremony ID. No second
	// RegisterCertificate call or new issue event is expected.
	tca.cadb.EXPECT().GetCertificate(gomock.Any(), recorded.ID.UInt64()).Return(&recorded, nil)
	recovered, err := svc.ExecuteCeremony(admin, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	assert.Equal(t, signed, recovered.IssuerCertificate)
	assert.Equal(t, done.Ceremony.RefID, recovered.Ceremony.RefID)

	// the activation, back at the tier that made the key
	activation := &privpb.ActivateIssuerRequest{
		ID:            pending.ID,
		Certificate:   signed.Certificate.Pem,
		Intermediates: signed.Intermediates,
		Root:          signed.Root,
	}
	_, err = svc.ActivateIssuer(admin, activation)
	assert.EqualError(t, err, "conflict: a ceremony with 2 approvals is required")
	c, err = svc.CreateCeremony(admin, &privpb.CreateCeremonyRequest{IssuerActivation: activation})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyType_IssuerActivation, c.Type)
	assert.Equal(t, "L1", c.Label)
	assert.Equal(t, pending.ID, c.Preview.IssuerID)
	assert.Equal(t, "L1", c.Preview.IssuerLabel)
	assert.Equal(t, signed.Certificate.Sha256, c.Preview.Sha256, "the digest of the certificate that is installed")
	assert.Equal(t, "CN=Tier L1", c.Preview.Subject)
	approve(c)
	activateRow(tca)
	done, err = svc.ExecuteCeremony(admin, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Active, done.Issuer.Status)
	assert.Equal(t, pending.ID, done.Ceremony.RefID)

	// the settings and the archival are one person's
	tca.cadb.EXPECT().UpdateIssuer(gomock.Any(), gomock.Any()).DoAndReturn(
		func(_ context.Context, req *query.UpdateIssuerRequest) (*model.Issuer, error) {
			return tca.rows.update(xdb.NewID(req.ID), func(m *model.Issuer) { m.Status = req.Status }), nil
		}).Times(2)
	archived, err := svc.UpdateIssuer(admin, &privpb.UpdateIssuerRequest{ID: pending.ID, Status: pb.IssuerStatus_Archived})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Archived, archived.Status)

	// the destruction of the key is not
	destruction := &privpb.UpdateIssuerRequest{ID: pending.ID, Status: pb.IssuerStatus_Destroyed}
	_, err = svc.UpdateIssuer(admin, destruction)
	assert.EqualError(t, err, "conflict: a ceremony with 2 approvals is required")
	c, err = svc.CreateCeremony(admin, &privpb.CreateCeremonyRequest{IssuerDestruction: destruction})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyType_IssuerDestruction, c.Type)
	assert.Equal(t, pending.ID, c.Preview.IssuerID)
	assert.Equal(t, signed.Certificate.Sha256, c.Preview.Sha256)
	approve(c)
	done, err = svc.ExecuteCeremony(admin, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Destroyed, done.Issuer.Status)

	// an import by the URI of its key
	c, err = svc.CreateCeremony(admin, &privpb.CreateCeremonyRequest{
		IssuerImport: &privpb.ImportIssuerRequest{
			Label:       "BYO",
			Type:        pb.AuthorityType_Issuing,
			Certificate: tca.issuer.Pem,
			Root:        tca.root.Pem,
			KeyURI:      "pkcs11:nope",
		},
	})
	assert.ErrorContains(t, err, "bad_request: failed to import issuer:")
	assert.Nil(t, c)
}

func TestService_Ceremony_Failed(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca, svc := newCeremonyCA(t, ctrl)
	ctx := testCtx(orgAdminUser, "1")

	c, err := svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R2")})
	require.NoError(t, err)
	require.Equal(t, pb.CeremonyStatus_Approved, c.Status)

	// the state changed since the approval: the checks refuse, and the
	// ceremony is as it was
	taken := tca.newRoot(t, testOrgID(), xdb.ID(0), "R2")
	_, err = svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "conflict: issuer label is already registered: R2: ReplaceID "+taken.ID.String()+" replaces its active issuer")
	row := tca.ceremonies.row(c.ID)
	assert.Equal(t, pb.CeremonyStatus_Approved, row.Status)
	assert.True(t, row.LockedUntil.IsZero())
	tca.rows.mu.Lock()
	delete(tca.rows.issuers, taken.ID.UInt64())
	tca.rows.mu.Unlock()

	// an operation that fails once it runs leaves the ceremony Failed with
	// the error the caller got
	tca.cadb.EXPECT().RegisterIssuer(gomock.Any(), gomock.Any(), gomock.Not(gomock.Nil())).
		Return(nil, assert.AnError)
	_, err = svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "unexpected: failed to register issuer")
	got, err := svc.GetCeremony(ctx, &privpb.GetCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Failed, got.Status)
	assert.Equal(t, "failed to register issuer", got.Error)
	assert.Equal(t, testCallerEmail, got.ExecutedBy)
	assert.Empty(t, got.RefID)
	assert.True(t, tca.ceremonies.row(c.ID).LockedUntil.IsZero(), "the lease is released")
	evt := tca.events.last(pb.EventType_CeremonyExecuted)
	require.NotNil(t, evt)
	assert.Equal(t, "Ceremony failed", evt.Title)
	list, err := svc.ListCeremonies(ctx, &privpb.ListCeremoniesRequest{Status: pb.CeremonyStatus_Failed})
	require.NoError(t, err)
	assert.Len(t, list.Ceremonies, 1)

	// it keeps its approvals and runs again
	storeRootIssuer(tca, nil)
	done, err := svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Executed, done.Ceremony.Status)
	assert.Empty(t, done.Ceremony.Error)
	assert.Equal(t, done.Issuer.ID, done.Ceremony.RefID)

	// a stored request that is not the one of the digest runs nothing
	c, err = svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R5")})
	require.NoError(t, err)
	tca.ceremonies.change(c.ID, func(m *model.Ceremony) {
		m.Request = append([]byte{}, m.Request...)
		m.Request[len(m.Request)-1] ^= 1
	})
	_, err = svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "unexpected: invalid ceremony request")
	_, err = svc.GetCeremony(ctx, &privpb.GetCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "unexpected: invalid ceremony request")

	// nor does a ceremony whose approvals are not the ones its status says
	c, err = svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R6")})
	require.NoError(t, err)
	tca.ceremonies.change(c.ID, func(m *model.Ceremony) { m.Required = 2 })
	_, err = svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	assert.EqualError(t, err, "conflict: the ceremony has 1 of the 2 approvals it requires")
}

// TestService_Ceremony_Concurrent executes one ceremony from many calls at
// once: one of them runs the operation
func TestService_Ceremony_Concurrent(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	defer ctrl.Finish()
	tca, svc := newCeremonyCA(t, ctrl)
	const callers = 8

	c, err := svc.CreateCeremony(testCtx(orgAdminUser, "1"), &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R2")})
	require.NoError(t, err)

	storeRootIssuer(tca, nil)
	var wg sync.WaitGroup
	results := make([]*pb.ExecuteCeremonyResponse, callers)
	errs := make([]error, callers)
	start := make(chan struct{})
	for i := range callers {
		wg.Go(func() {
			<-start
			// each call has its own context: an xdb.ID is not shared
			results[i], errs[i] = svc.ExecuteCeremony(testCtx(orgAdminUser, "1"), &privpb.ExecuteCeremonyRequest{ID: c.ID})
		})
	}
	close(start)
	wg.Wait()

	var executed int
	for i, err := range errs {
		if err == nil {
			executed++
			assert.Equal(t, pb.CeremonyStatus_Executed, results[i].Ceremony.Status)
			continue
		}
		root, findErr := tca.rows.findIssuer(t.Context(), 1, 0, "R2")
		require.NoError(t, findErr)
		assert.Contains(t, []string{
			"conflict: the ceremony is being executed, or is no longer approved",
			"conflict: the ceremony is Executed: it is not executed",
			// the checks of a call that lost see the issuer the winner made
			"conflict: issuer label is already registered: R2: ReplaceID " + root.ID.String() + " replaces its active issuer",
		}, err.Error())
	}
	assert.Equal(t, 1, executed)
	assert.Equal(t, 1, tca.events.count(pb.EventType_IssuerRegistered))
	assert.Equal(t, 1, tca.events.count(pb.EventType_CeremonyExecuted))
}

func TestCeremonyParentPolicy(t *testing.T) {
	t.Parallel()
	tca, svc := newCeremonyCA(t, gomock.NewController(t))
	ctx := testCtx(orgAdminUser, "1")
	child := &privpb.RegisterIssuerRequest{
		Label:     "ProjectChild",
		Type:      pb.AuthorityType_Intermediate,
		Subject:   &pb.X509Subject{CommonName: "Project Child"},
		Profile:   testCAProfile,
		ParentID:  tca.root.ID.String(),
		ProjectID: "201",
	}
	create := &privpb.CreateCeremonyRequest{ProjectID: "201", IssuerKey: child}
	tca.ceremonies.policy(testOrgID(), 201, 1)
	c, err := svc.CreateCeremony(ctx, create)
	require.NoError(t, err)
	require.Equal(t, uint32(1), c.Required)
	tca.ceremonies.policy(testOrgID(), 0, 2)
	_, err = svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
	assert.ErrorContains(t, err, "now asks for 2 approvals")
	_, err = svc.RegisterIssuer(ctx, child)
	assert.EqualError(t, err, "conflict: a ceremony with 2 approvals is required")
	c, err = svc.CreateCeremony(ctx, create)
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Pending, c.Status)
	assert.Equal(t, uint32(2), c.Required)
	_, err = svc.ApproveCeremony(testCtx(projectAdminUser, "1"), &privpb.ApproveCeremonyRequest{ID: c.ID, Digest: c.Digest})
	assert.EqualError(t, err, "forbidden: access denied")
	_, err = svc.ApproveCeremony(testCtx(orgSecurityUser, "1"), &privpb.ApproveCeremonyRequest{ID: c.ID, Digest: c.Digest})
	require.NoError(t, err)

	tca.ceremonies.policy(testOrgID(), 201, 3)
	c, err = svc.CreateCeremony(ctx, create)
	require.NoError(t, err)
	assert.Equal(t, uint32(3), c.Required)
	child.ProjectID = ""
	c, err = svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{IssuerKey: child})
	require.NoError(t, err)
	assert.Equal(t, uint32(2), c.Required)
}

func TestCeremonyResolvedInputs(t *testing.T) {
	for _, change := range []string{"profile", "default provider", "legacy request"} {
		t.Run(change, func(t *testing.T) {
			t.Parallel()
			tca, svc := newCeremonyCA(t, gomock.NewController(t))
			ctx := testCtx(orgAdminUser, "1")
			c, err := svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("TestRoot")})
			require.NoError(t, err)
			switch change {
			case "profile":
				def := rootProfileDef(ceremonyRootProfile)
				def.CAConstraint.MaxPathLen = 1
				tca.addProfile(testOrgID(), 0, def)
				svc.invalidateProfile(testOrgID(), 0, def.Label)
			case "default provider":
				tca.withKeyProviders(t)
				svc = tca.service()
			case "legacy request":
				tca.ceremonies.change(c.ID, func(row *model.Ceremony) {
					row.Request = splitRequest(row.Request)
					row.Digest = model.CeremonyDigest(row.Request)
				})
			}
			_, err = svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
			assert.EqualError(t, err, "conflict: the ceremony inputs changed, create a new ceremony")
			stored, err := svc.GetCeremony(ctx, &privpb.GetCeremonyRequest{ID: c.ID})
			require.NoError(t, err)
			assert.Equal(t, c.Request, stored.Request)
			assert.Equal(t, pb.CeremonyStatus_Approved, stored.Status)
			assert.Zero(t, tca.events.count(pb.EventType_IssuerRegistered))
		})
	}
}

func TestPolicyConcurrentFirstWrite(t *testing.T) {
	t.Parallel()
	for _, project := range []string{"", "201"} {
		tca, svc := newCeremonyCA(t, gomock.NewController(t))
		ctx := testCtx(orgOwnerUser, "1")
		prepared := make(chan struct{})
		saved := make(chan struct{})
		result := make(chan error, 1)
		go func() {
			owner := testCtx(orgOwnerUser, "1")
			change, err := svc.prepareSetPolicy(owner, &privpb.SetPolicyRequest{
				ProjectID:   project,
				Approvals:   1,
				CeremonyTTL: "24h",
			})
			close(prepared)
			<-saved
			if err == nil {
				_, err = svc.direct(owner, change)
			}
			result <- err
		}()
		<-prepared
		_, err := svc.SetPolicy(ctx, &privpb.SetPolicyRequest{Approvals: 2})
		close(saved)
		require.NoError(t, err)
		assert.EqualError(t, <-result, "conflict: a ceremony with 2 approvals is required")
		current, err := svc.GetPolicy(ctx, &privpb.GetPolicyRequest{ProjectID: project})
		require.NoError(t, err)
		assert.Equal(t, uint32(2), current.Approvals)
		assert.Equal(t, 1, tca.events.count(pb.EventType_PolicyChanged))
	}
}

// interruptedCommit intercepts only the transactional methods. No write
// is expected on the outer provider until the failure is recorded.
type interruptedCommit struct {
	db.CaDb
	pending *model.Certificate
}

func (f *interruptedCommit) WithAuthorityTx(_ context.Context, _ uint64, _ bool, run func(db.AuthorityTx) error) error {
	return run(f)
}

func (f *interruptedCommit) RegisterCertificate(_ context.Context, m *model.Certificate, _ *model.Event) (*model.Certificate, error) {
	pending := *m
	pending.ID = xdb.NewID(901)
	f.pending = &pending
	return &pending, nil
}

func (f *interruptedCommit) CompleteCeremony(ctx context.Context, req *query.CompleteCeremonyRequest) (*model.Ceremony, error) {
	if req.Status == pb.CeremonyStatus_Failed {
		return f.CaDb.CompleteCeremony(ctx, req)
	}
	if f.pending == nil || f.pending.ID.UInt64() != req.RefID || req.LockedUntil.IsZero() {
		return nil, assert.AnError
	}
	f.pending = nil
	return nil, context.Canceled
}

func TestCeremonyInterruptedCommit(t *testing.T) {
	t.Parallel()
	tca, svc := newCeremonyCA(t, gomock.NewController(t))
	ctx := testCtx(orgAdminUser, "1")
	pending := tca.newPending(t, testOrgID(), 0, "pending")
	c, err := svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{
		IssuerCertificate: &privpb.SignIssuerCertificateRequest{
			IssuerID: tca.root.ID.String(),
			Profile:  testCAProfile,
			Request:  pending.CsrPem,
		},
	})
	require.NoError(t, err)
	interrupted := &interruptedCommit{CaDb: svc.db}
	svc.db = interrupted
	req := &privpb.ExecuteCeremonyRequest{ID: c.ID}
	_, err = svc.ExecuteCeremony(ctx, req)
	require.ErrorContains(t, err, "failed to commit authority operation")
	assert.Nil(t, interrupted.pending)
	failed := tca.ceremonies.row(c.ID)
	assert.Equal(t, pb.CeremonyStatus_Failed, failed.Status)
	assert.True(t, failed.RefID.IsZero())
	svc.db = interrupted.CaDb
	storeIssuerCertificate(tca, nil)
	done, err := svc.ExecuteCeremony(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, "900", done.Ceremony.RefID)
}

// expiringRun runs an operation until the deadline of its call and, as the
// DB, does nothing for a context that has ended
type expiringRun struct {
	db.CaDb
}

func (f *expiringRun) WithAuthorityTx(ctx context.Context, _ uint64, _ bool, _ func(db.AuthorityTx) error) error {
	<-ctx.Done()
	return ctx.Err()
}

func (f *expiringRun) CompleteCeremony(ctx context.Context, req *query.CompleteCeremonyRequest) (*model.Ceremony, error) {
	if err := ctx.Err(); err != nil {
		return nil, err
	}
	if _, ok := ctx.Deadline(); !ok {
		return nil, assert.AnError
	}
	return f.CaDb.CompleteCeremony(ctx, req)
}

// TestCeremonyDeadline records the failure of an execution that its
// deadline ended: the ceremony runs again at once, not after the lease
func TestCeremonyDeadline(t *testing.T) {
	t.Parallel()
	tca, svc := newCeremonyCA(t, gomock.NewController(t))
	ctx := testCtx(orgAdminUser, "1")
	c, err := svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R2")})
	require.NoError(t, err)

	caDb := svc.db
	runCtx, cancel := context.WithTimeout(ctx, 50*time.Millisecond)
	defer cancel()
	svc.db = &expiringRun{CaDb: caDb}
	req := &privpb.ExecuteCeremonyRequest{ID: c.ID}
	_, err = svc.ExecuteCeremony(runCtx, req)
	require.ErrorContains(t, err, "failed to commit authority operation")
	require.ErrorIs(t, runCtx.Err(), context.DeadlineExceeded)
	failed := tca.ceremonies.row(c.ID)
	assert.Equal(t, pb.CeremonyStatus_Failed, failed.Status)
	assert.Equal(t, "failed to commit authority operation", failed.Error)
	assert.Equal(t, testCallerEmail, failed.ExecutedBy)
	evt := tca.events.last(pb.EventType_CeremonyExecuted)
	require.NotNil(t, evt)
	assert.Equal(t, "Ceremony failed", evt.Title)
	assert.Equal(t, testCallerEmail, evt.Email.String(), "the caller of the ended request")
	assert.True(t, failed.LockedUntil.IsZero(), "the lease is released")

	svc.db = caDb
	storeRootIssuer(tca, nil)
	done, err := svc.ExecuteCeremony(ctx, req)
	require.NoError(t, err)
	assert.Equal(t, pb.CeremonyStatus_Executed, done.Ceremony.Status)
}

// TestExecutionLease_OutlivesRequest keeps the lease of an execution above
// the bound the backend listener puts on the request that runs it, so that
// a ceremony is not claimed again while its execution can still commit
func TestExecutionLease_OutlivesRequest(t *testing.T) {
	cfg, err := testutils.LoadConfig("UNIT_TEST")
	require.NoError(t, err)
	srv := cfg.HTTPServers[config.BackendServerName]
	require.NotNil(t, srv)
	assert.Positive(t, srv.Timeouts.Handler)
	assert.Less(t, srv.Timeouts.Handler+detachedTimeout, executionLease)
}

func TestConcurrentPolicyEdits(t *testing.T) {
	t.Parallel()
	_, svc := newCeremonyCA(t, gomock.NewController(t))
	start := make(chan struct{})
	ready := make(chan struct{}, 2)
	results := make(chan error, 2)
	for _, ttl := range []string{"24h", "48h"} {
		go func() {
			ctx := testCtx(orgOwnerUser, "1")
			op, err := svc.prepareSetPolicy(ctx, &privpb.SetPolicyRequest{
				Approvals:   1,
				CeremonyTTL: ttl,
			})
			ready <- struct{}{}
			<-start
			if err == nil {
				_, err = svc.direct(ctx, op)
			}
			results <- err
		}()
	}
	<-ready
	<-ready
	close(start)
	first, second := <-results, <-results
	if first != nil {
		first, second = second, first
	}
	require.NoError(t, first)
	assert.EqualError(t, second, "conflict: the approval policy changed, review it again")
}

// textCeremonies refuses the result of a ceremony whose error is not text
// the database stores, as PostgreSQL does for a text that ends in a part of
// a character
type textCeremonies struct {
	db.CaDb
}

// CompleteCeremony records the result of a ceremony whose error is UTF-8
func (f *textCeremonies) CompleteCeremony(ctx context.Context, req *query.CompleteCeremonyRequest) (*model.Ceremony, error) {
	if !utf8.ValidString(req.Error) {
		return nil, errors.New(`pq: invalid byte sequence for encoding "UTF8"`)
	}
	return f.CaDb.CompleteCeremony(ctx, req)
}

// TestService_Ceremony_FailedMessage records the failure of a ceremony with
// a message that is longer than its column: it is cut on a character. A cut
// that divided a character would leave text the database refuses, and the
// ceremony would stay claimed until its lease lapses, with no event of its
// failure.
func TestService_Ceremony_FailedMessage(t *testing.T) {
	t.Parallel()
	limit := model.MaxLenForDescription
	for _, tc := range []struct {
		name string
		msg  string
		// exp is the message that is recorded
		exp string
	}{
		{
			name: "short",
			msg:  "the provider refused the key",
			exp:  "the provider refused the key",
		},
		{
			name: "as long as the column",
			msg:  strings.Repeat("a", limit-2) + "é",
			exp:  strings.Repeat("a", limit-2) + "é",
		},
		{
			name: "longer than the column",
			msg:  strings.Repeat("a", limit+1),
			exp:  strings.Repeat("a", limit),
		},
		{
			name: "character of two bytes across the cut",
			msg:  strings.Repeat("a", limit-1) + "é and more",
			exp:  strings.Repeat("a", limit-1),
		},
		{
			name: "character of three bytes across the cut",
			msg:  strings.Repeat("a", limit-2) + "€ and more",
			exp:  strings.Repeat("a", limit-2),
		},
		{
			name: "characters of two bytes only",
			msg:  strings.Repeat("é", limit),
			exp:  strings.Repeat("é", limit/2),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			tca, svc := newCeremonyCA(t, gomock.NewController(t))
			svc.db = &textCeremonies{CaDb: svc.db}
			ctx := testCtx(orgAdminUser, "1")
			c, err := svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{IssuerKey: rootKey("R2")})
			require.NoError(t, err)
			id, err := xdb.ParseID(c.ID)
			require.NoError(t, err)
			claimed, err := svc.db.ClaimCeremony(ctx, &query.ClaimCeremonyRequest{
				ID:    id.UInt64(),
				OrgID: testOrgID().UInt64(),
				From:  ceremonyRunnable,
				Lease: executionLease,
			})
			require.NoError(t, err)
			require.False(t, claimed.LockedUntil.IsZero())

			svc.ceremonyFailed(ctx, claimed, &person{email: testCallerEmail}, status.Error(codes.Internal, tc.msg))
			failed := tca.ceremonies.row(c.ID)
			assert.Equal(t, pb.CeremonyStatus_Failed, failed.Status)
			assert.Equal(t, tc.exp, failed.Error)
			assert.LessOrEqual(t, len(failed.Error), limit)
			assert.True(t, utf8.ValidString(failed.Error))
			assert.True(t, failed.LockedUntil.IsZero(), "the lease is released")
			evt := tca.events.last(pb.EventType_CeremonyExecuted)
			require.NotNil(t, evt)
			assert.Equal(t, "Ceremony failed", evt.Title)
			assert.True(t, strings.HasSuffix(evt.Description.String(), "failed: "+tc.exp), "the event has the message that is recorded")
			assert.NoError(t, evt.Validate())
		})
	}
}
