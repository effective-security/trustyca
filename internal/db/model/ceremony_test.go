package model_test

import (
	"crypto/sha256"
	"encoding/hex"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_CaPolicy(t *testing.T) {
	t.Parallel()

	def := model.DefaultPolicy(xdb.NewID(2))
	require.NoError(t, def.Validate())
	assert.Equal(t, uint32(1), def.Approvals)
	assert.Equal(t, 7*24*time.Hour, def.TTL())
	assert.True(t, def.ID.IsZero())
	p := def.Pb()
	assert.Equal(t, "2", p.OrgID)
	assert.Empty(t, p.ProjectID)
	assert.Equal(t, uint32(1), p.Approvals)
	assert.Equal(t, "168h0m0s", p.CeremonyTTL)
	assert.Empty(t, p.UpdatedAt, "the default was never set")

	m := &model.CaPolicy{
		ID:        xdb.NewID(1),
		OrgID:     xdb.NewID(2),
		ProjectID: xdb.NewID(3),
		Approvals: 2,
		UpdatedAt: xdb.Now(),
	}
	m.SetTTL(36*time.Hour + 900*time.Millisecond)
	assert.Equal(t, int64(36*3600), m.CeremonyTTL, "whole seconds")
	require.NoError(t, m.Validate())
	p = m.Pb()
	assert.Equal(t, "3", p.ProjectID)
	assert.Equal(t, uint32(2), p.Approvals)
	assert.Equal(t, "36h0m0s", p.CeremonyTTL)
	assert.Equal(t, m.UpdatedAt.String(), p.UpdatedAt)

	invalid := func(change func(m *model.CaPolicy), exp string) {
		t.Helper()
		c := *m
		change(&c)
		assert.EqualError(t, c.Validate(), exp)
	}
	invalid(func(m *model.CaPolicy) { m.OrgID = xdb.ID(0) }, "invalid org ID: required")
	invalid(func(m *model.CaPolicy) { m.Approvals = 0 }, "invalid approvals: at least one is required")
	invalid(func(m *model.CaPolicy) { m.SetTTL(model.MinCeremonyTTL - time.Second) }, "invalid ceremony TTL: 59m59s")
	invalid(func(m *model.CaPolicy) { m.SetTTL(model.MaxCeremonyTTL + time.Second) }, "invalid ceremony TTL: 2160h0m1s")
	for _, ttl := range []time.Duration{model.MinCeremonyTTL, model.MaxCeremonyTTL} {
		c := *m
		c.SetTTL(ttl)
		assert.NoError(t, c.Validate(), ttl.String())
	}
}

func Test_Ceremony(t *testing.T) {
	t.Parallel()

	request := []byte("the frozen request")
	digest := model.CeremonyDigest(request)
	sum := sha256.Sum256(request)
	assert.Equal(t, hex.EncodeToString(sum[:]), digest, "the SHA-256 of the bytes, in hex")
	assert.Len(t, digest, 64)
	assert.Equal(t, strings.ToLower(digest), digest)
	assert.NotEqual(t, digest, model.CeremonyDigest([]byte("the frozen request.")))
	assert.Equal(t, "user:42", model.UserPrincipal(xdb.NewID(42)))

	now := time.Now()
	m := &model.Ceremony{
		ID:          xdb.NewID(1),
		OrgID:       xdb.NewID(2),
		ProjectID:   xdb.NewID(3),
		Type:        pb.CeremonyType_IssuerKey,
		Status:      pb.CeremonyStatus_Pending,
		Label:       "root",
		Description: "the root of the org",
		Request:     request,
		Digest:      digest,
		Required:    2,
		RequestedBy: xdb.NewID(42),
		Requester:   "admin@example.com",
		ExpiresAt:   xdb.UTC(now.Add(time.Hour)),
		CreatedAt:   xdb.UTC(now),
		UpdatedAt:   xdb.UTC(now),
	}
	require.NoError(t, m.SetPreview(&pb.CeremonyPreview{
		Subject: "CN=Root",
		IsCA:    true,
		PathLen: -1,
	}))
	require.NoError(t, m.Validate())

	invalid := func(change func(m *model.Ceremony), exp string) {
		t.Helper()
		c := *m
		change(&c)
		assert.EqualError(t, c.Validate(), exp)
	}
	invalid(func(m *model.Ceremony) { m.OrgID = xdb.ID(0) }, "invalid org ID: required")
	invalid(func(m *model.Ceremony) { m.Type = pb.CeremonyType_Unknown }, "invalid ceremony type")
	invalid(func(m *model.Ceremony) { m.Status = pb.CeremonyStatus_Unknown }, "invalid ceremony status")
	invalid(func(m *model.Ceremony) { m.Label = "" }, "invalid label: required")
	invalid(func(m *model.Ceremony) { m.Label = strings.Repeat("l", model.MaxLenForLabel+1) }, "invalid label length: 65")
	invalid(func(m *model.Ceremony) { m.Description = strings.Repeat("d", model.MaxLenForDescription+1) }, "invalid description length: 1025")
	invalid(func(m *model.Ceremony) { m.Request = nil }, "invalid ceremony request: required")
	invalid(func(m *model.Ceremony) { m.Digest = digest[:63] }, "invalid ceremony digest")
	// the digest is the one of the request, not one a caller gives
	invalid(func(m *model.Ceremony) { m.Request = []byte("another request") }, "invalid ceremony digest")
	invalid(func(m *model.Ceremony) { m.Digest = strings.ToUpper(digest) }, "invalid ceremony digest")
	invalid(func(m *model.Ceremony) { m.Required = 0 }, "invalid required approvals")
	invalid(func(m *model.Ceremony) { m.RequestedBy = xdb.ID(0) }, "invalid requester: required")
	invalid(func(m *model.Ceremony) { m.ExpiresAt = xdb.Time{} }, "invalid expiration time: required")

	p, err := m.Pb(now)
	require.NoError(t, err)
	assert.Equal(t, "1", p.ID)
	assert.Equal(t, "2", p.OrgID)
	assert.Equal(t, "3", p.ProjectID)
	assert.Equal(t, pb.CeremonyType_IssuerKey, p.Type)
	assert.Equal(t, pb.CeremonyStatus_Pending, p.Status)
	assert.Equal(t, "root", p.Label)
	assert.Equal(t, "the root of the org", p.Description)
	assert.Equal(t, digest, p.Digest)
	assert.Equal(t, uint32(2), p.Required)
	assert.Equal(t, "42", p.RequestedBy)
	assert.Equal(t, "admin@example.com", p.Requester)
	assert.Equal(t, "CN=Root", p.Preview.Subject)
	assert.True(t, p.Preview.IsCA)
	assert.Equal(t, int32(-1), p.Preview.PathLen)
	assert.Empty(t, p.RefID)
	assert.Empty(t, p.ExecutedAt)
	assert.Equal(t, m.ExpiresAt.String(), p.ExpiresAt)
	assert.Empty(t, p.Request, "the caller adds the request")
	assert.Empty(t, p.Approvals, "and the approvals")

	// a ceremony without a preview has an empty one
	c := *m
	require.NoError(t, c.SetPreview(nil))
	preview, err := c.GetPreview()
	require.NoError(t, err)
	assert.Empty(t, preview.Subject)
	c.Preview = model.JSON("{")
	_, err = c.GetPreview()
	assert.ErrorContains(t, err, "invalid preview of ceremony 1")
	_, err = c.Pb(now)
	assert.ErrorContains(t, err, "invalid preview of ceremony 1")
}

// Test_Ceremony_StatusAt covers the status of a ceremony at a time: the
// ones that wait expire, the others keep what they ended with
func Test_Ceremony_StatusAt(t *testing.T) {
	t.Parallel()

	now := time.Now()
	assert.Equal(t, []pb.CeremonyStatus_Enum{
		pb.CeremonyStatus_Pending,
		pb.CeremonyStatus_Approved,
		pb.CeremonyStatus_Failed,
	}, model.CeremonyWaits())
	// the list is the caller's to change
	model.CeremonyWaits()[0] = pb.CeremonyStatus_Executed
	assert.Equal(t, pb.CeremonyStatus_Pending, model.CeremonyWaits()[0])

	for _, tc := range []struct {
		status  pb.CeremonyStatus_Enum
		waits   bool
		expired pb.CeremonyStatus_Enum
	}{
		{pb.CeremonyStatus_Pending, true, pb.CeremonyStatus_Expired},
		{pb.CeremonyStatus_Approved, true, pb.CeremonyStatus_Expired},
		{pb.CeremonyStatus_Failed, true, pb.CeremonyStatus_Expired},
		{pb.CeremonyStatus_Rejected, false, pb.CeremonyStatus_Rejected},
		{pb.CeremonyStatus_Canceled, false, pb.CeremonyStatus_Canceled},
		{pb.CeremonyStatus_Executed, false, pb.CeremonyStatus_Executed},
	} {
		m := &model.Ceremony{
			Status:    tc.status,
			ExpiresAt: xdb.UTC(now),
		}
		assert.Equal(t, tc.waits, m.Waits(), tc.status.String())
		assert.Equal(t, tc.status, m.StatusAt(now.Add(-time.Second)), tc.status.String())
		assert.Equal(t, tc.expired, m.StatusAt(now), "%s at its time", tc.status.String())
		assert.Equal(t, tc.expired, m.StatusAt(now.Add(time.Hour)), tc.status.String())
		m.ExpiresAt = xdb.Time{}
		assert.Equal(t, tc.status, m.StatusAt(now.Add(time.Hour)), "%s without a time", tc.status.String())
	}
}

func Test_CeremonyApproval(t *testing.T) {
	t.Parallel()

	digest := model.CeremonyDigest([]byte("request"))
	m := &model.CeremonyApproval{
		ID:         xdb.NewID(1),
		CeremonyID: xdb.NewID(5),
		OrgID:      xdb.NewID(2),
		Principal:  model.UserPrincipal(xdb.NewID(42)),
		Email:      "security@example.com",
		Decision:   pb.ApprovalDecision_Approved,
		Comment:    "compared on a call",
		Digest:     digest,
		CreatedAt:  xdb.Now(),
	}
	require.NoError(t, m.Validate())

	invalid := func(change func(m *model.CeremonyApproval), exp string) {
		t.Helper()
		c := *m
		change(&c)
		assert.EqualError(t, c.Validate(), exp)
	}
	invalid(func(m *model.CeremonyApproval) { m.OrgID = xdb.ID(0) }, "invalid org ID: required")
	invalid(func(m *model.CeremonyApproval) { m.CeremonyID = xdb.ID(0) }, "invalid ceremony ID: required")
	invalid(func(m *model.CeremonyApproval) { m.Principal = "" }, "invalid principal: required")
	invalid(func(m *model.CeremonyApproval) { m.Principal = strings.Repeat("p", model.MaxLenForPrincipal+1) }, "invalid principal length: 65")
	invalid(func(m *model.CeremonyApproval) { m.Decision = pb.ApprovalDecision_Unknown }, "invalid decision")
	invalid(func(m *model.CeremonyApproval) { m.Comment = strings.Repeat("c", model.MaxLenForDescription+1) }, "invalid comment length: 1025")
	invalid(func(m *model.CeremonyApproval) { m.Digest = "abc" }, "invalid digest")

	p := m.Pb()
	assert.Equal(t, "user:42", p.Principal)
	assert.Equal(t, "security@example.com", p.Email)
	assert.Equal(t, pb.ApprovalDecision_Approved, p.Decision)
	assert.Equal(t, "compared on a call", p.Comment)
	assert.Equal(t, digest, p.Digest)
	assert.Equal(t, m.CreatedAt.String(), p.CreatedAt)

	rejected := *m
	rejected.Decision = pb.ApprovalDecision_Rejected
	other := *m
	other.CeremonyID = xdb.NewID(6)
	list := model.CeremonyApprovalSlice{m, &rejected, &other}
	assert.Equal(t, uint32(2), list.Approved())
	assert.Zero(t, model.CeremonyApprovalSlice(nil).Approved())
	by := list.ByCeremony()
	require.Len(t, by, 2)
	require.Len(t, by[5], 2)
	assert.Equal(t, pb.ApprovalDecision_Approved, by[5][0].Decision)
	assert.Equal(t, pb.ApprovalDecision_Rejected, by[5][1].Decision)
	assert.Len(t, by[6], 1)

	rows := model.CeremonySlice{{ID: xdb.NewID(9)}, {ID: xdb.NewID(8)}}
	assert.Equal(t, []uint64{9, 8}, rows.IDs())
	assert.Empty(t, model.CeremonySlice(nil).IDs())
	res := &model.CeremonyResult{Rows: rows}
	assert.Nil(t, res.NextPage())
	res.HasNextPage = true
	res.Cursor = "next"
	assert.Equal(t, "next", res.NextPage().Cursor)
}
