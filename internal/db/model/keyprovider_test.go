package model_test

import (
	"strings"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/lib/pq"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func Test_KeyProvider_Validate(t *testing.T) {
	t.Parallel()

	const (
		region  = "us-west-2"
		wrapped = "wrapped"
		roleARN = "arn:aws:iam::123456789012:role/trustyca"
	)
	valid := func() *model.KeyProvider {
		return &model.KeyProvider{
			ID:          xdb.NewID(1),
			OrgID:       xdb.NewID(2),
			Name:        "Own.kms_1-a",
			Cloud:       pb.KeyProviderCloud_AWS,
			Status:      pb.KeyProviderStatus_Active,
			ExternalID:  strings.Repeat("a", 32),
			Config:      model.JSON(`{"region":"` + region + `"}`),
			Credentials: wrapped,
			VerifiedAt:  xdb.UTC(time.Now()),
		}
	}
	tcases := []struct {
		name string
		mod  func(m *model.KeyProvider)
		err  string
	}{
		{"valid", func(*model.KeyProvider) {}, ""},
		{"pending without credentials", func(m *model.KeyProvider) {
			m.Status = pb.KeyProviderStatus_Pending
			m.Credentials = ""
			m.VerifiedAt = xdb.Time{}
		}, ""},
		{"role", func(m *model.KeyProvider) {
			m.Credentials = ""
			m.Config = model.JSON(`{"role_arn":"` + roleARN + `"}`)
		}, ""},
		{"google", func(m *model.KeyProvider) {
			m.Cloud = pb.KeyProviderCloud_GCP
			m.ExternalID = ""
		}, ""},
		{"org", func(m *model.KeyProvider) { m.OrgID = xdb.ID(0) }, "org"},
		{"no name", func(m *model.KeyProvider) { m.Name = "" }, "invalid name"},
		{"long name", func(m *model.KeyProvider) { m.Name = strings.Repeat("a", 65) }, "invalid name"},
		{"name with a separator", func(m *model.KeyProvider) { m.Name = "a;b" }, "invalid name"},
		{"long description", func(m *model.KeyProvider) { m.Description = strings.Repeat("a", 1025) }, "invalid description"},
		{"cloud", func(m *model.KeyProvider) { m.Cloud = pb.KeyProviderCloud_Unknown }, "invalid cloud"},
		{"short external ID", func(m *model.KeyProvider) { m.ExternalID = "guess" }, "invalid external ID"},
		{"long external ID", func(m *model.KeyProvider) { m.ExternalID = strings.Repeat("a", 65) }, "invalid external ID"},
		{"external ID of google", func(m *model.KeyProvider) { m.Cloud = pb.KeyProviderCloud_GCP }, "invalid external ID"},
		{"type", func(m *model.KeyProvider) { m.Types = pq.Int64Array{99} }, "invalid authority type: 99"},
		{"config", func(m *model.KeyProvider) { m.Config = model.JSON("{") }, "invalid config"},
		{"role and secret", func(m *model.KeyProvider) {
			m.Config = model.JSON(`{"role_arn":"` + roleARN + `"}`)
		}, "a role has no secret"},
		{"active without credentials", func(m *model.KeyProvider) { m.Credentials = "" }, "invalid credentials"},
		{"active and not verified", func(m *model.KeyProvider) { m.VerifiedAt = xdb.Time{} }, "invalid verification time"},
		{"status", func(m *model.KeyProvider) { m.Status = pb.KeyProviderStatus_Unknown }, "invalid key provider status"},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			m := valid()
			tc.mod(m)
			err := m.Validate()
			if tc.err == "" {
				assert.NoError(t, err)
				return
			}
			require.Error(t, err)
			assert.Contains(t, err.Error(), tc.err)
		})
	}
}

func Test_KeyProvider_Pb(t *testing.T) {
	t.Parallel()

	m := &model.KeyProvider{
		ID:          xdb.NewID(11),
		OrgID:       xdb.NewID(12),
		Name:        "own-kms",
		Cloud:       pb.KeyProviderCloud_AWS,
		Status:      pb.KeyProviderStatus_Active,
		ExternalID:  "external",
		Credentials: "wrapped-secret",
	}
	has, err := (&model.KeyProvider{}).HasCredentials()
	require.NoError(t, err)
	assert.False(t, has)
	has, err = m.HasCredentials()
	require.NoError(t, err)
	assert.True(t, has)

	assert.Nil(t, m.GetTypes())
	m.SetTypes([]pb.AuthorityType_Enum{pb.AuthorityType_Issuing, pb.AuthorityType_Root, pb.AuthorityType_Issuing})
	require.NoError(t, m.SetConfig(&model.KeyProviderConfig{
		Region:   "us-west-2",
		Identity: "AKIAIOSFODNN7EXAMPLE",
	}))
	res, err := m.Pb()
	require.NoError(t, err)
	assert.Equal(t, "own-kms", res.Name)
	assert.Equal(t, "us-west-2", res.Region)
	assert.Equal(t, "AKIAIOSFODNN7EXAMPLE", res.Identity)
	assert.Equal(t, "external", res.ExternalID)
	assert.Equal(t, []pb.AuthorityType_Enum{pb.AuthorityType_Root, pb.AuthorityType_Issuing}, res.AuthorityTypes)
	assert.NotContains(t, res.String(), "wrapped-secret")

	m.Config = model.JSON("{")
	_, err = m.Pb()
	assert.Error(t, err)
	_, err = m.HasCredentials()
	assert.Error(t, err)
}
