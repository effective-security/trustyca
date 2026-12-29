package ca

import (
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/cryptoprov/loader"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

const (
	optionsPrincipal = "arn:aws:iam::210987654321:role/trustyca-signer"
	// withoutGCP is why a build has no provider of Google Cloud
	withoutGCP = "build tag xpki_without_gcp"
)

// TestOrgProviderClouds covers the clouds an org can register an account of:
// what the build has of each is what xpki reports of its providers, and the
// manufacturer is the one of the keys of a row of the cloud
func TestOrgProviderClouds(t *testing.T) {
	t.Parallel()
	builds := map[string]loader.ProviderBuild{}
	for _, b := range loader.Providers() {
		builds[b.Manufacturer] = b
	}
	clouds := orgProviderClouds()
	require.Len(t, clouds, 2)
	assert.Equal(t, pb.KeyProviderCloud_AWS, clouds[0].cloud)
	assert.Equal(t, pb.KeyProviderCloud_GCP, clouds[1].cloud)
	for _, c := range clouds {
		name := c.cloud.String()
		build, ok := builds[c.manufacturer]
		require.True(t, ok, name)
		assert.Equal(t, build.Excluded, c.excluded, name)
		row := &model.KeyProvider{
			ID:    xdb.NewID(70),
			Cloud: c.cloud,
		}
		manufacturer, _ := keyURINames(row)
		assert.Equal(t, c.manufacturer, manufacturer, name)
		assert.Equal(t, c.manufacturer, describeOrgProvider(row).Pb().Manufacturer, name)
	}
}

// TestOrgProviderOptions covers what an org can register: the clouds of the
// build, each with the forms of the credentials that the server admits, the
// preferred one first
func TestOrgProviderOptions(t *testing.T) {
	t.Parallel()
	aws := func(forms ...pb.KeyProviderCredentialForm_Enum) *pb.OrgKeyProviderOption {
		return &pb.OrgKeyProviderOption{
			Cloud:        pb.KeyProviderCloud_AWS,
			Manufacturer: "AWSKMS",
			Forms:        forms,
		}
	}
	gcp := &pb.OrgKeyProviderOption{
		Cloud:        pb.KeyProviderCloud_GCP,
		Manufacturer: "GCPKMS",
		Forms:        []pb.KeyProviderCredentialForm_Enum{pb.KeyProviderCredentialForm_ServiceAccountKey},
	}
	for _, tc := range []struct {
		name string
		// without names the manufacturers that the build has no provider of
		without []string
		roles   bool
		exp     []*pb.OrgKeyProviderOption
	}{
		{
			name:  "with roles",
			roles: true,
			exp: []*pb.OrgKeyProviderOption{
				aws(pb.KeyProviderCredentialForm_Role, pb.KeyProviderCredentialForm_AccessKey),
				gcp,
			},
		},
		{
			name: "without roles",
			exp: []*pb.OrgKeyProviderOption{
				aws(pb.KeyProviderCredentialForm_AccessKey),
				gcp,
			},
		},
		{
			name:    "a build without Google Cloud",
			without: []string{"GCPKMS"},
			roles:   true,
			exp: []*pb.OrgKeyProviderOption{
				aws(pb.KeyProviderCredentialForm_Role, pb.KeyProviderCredentialForm_AccessKey),
			},
		},
		{
			name:    "a build without AWS",
			without: []string{"AWSKMS"},
			roles:   true,
			exp:     []*pb.OrgKeyProviderOption{gcp},
		},
		{
			name:    "a build without a cloud",
			without: []string{"AWSKMS", "GCPKMS"},
			roles:   true,
			exp:     []*pb.OrgKeyProviderOption{},
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			clouds := orgProviderClouds()
			for i := range clouds {
				clouds[i].excluded = ""
				for _, m := range tc.without {
					if clouds[i].manufacturer == m {
						clouds[i].excluded = "build tag of the test"
					}
				}
			}
			res := orgProviderOptions(clouds, tc.roles)
			require.Len(t, res, len(tc.exp))
			for i, exp := range tc.exp {
				assert.True(t, proto.Equal(exp, res[i]), "%v", res[i])
			}
		})
	}
}

// TestOrgKeyProviders_ExcludedCloud covers a server that was built without the
// provider of a cloud: the metadata does not offer the cloud, and a provider
// of it is refused when it is registered, since nothing could verify it
func TestOrgKeyProviders_ExcludedCloud(t *testing.T) {
	t.Parallel()
	dp, err := dataprotection.NewSymmetric([]byte("excluded-cloud"))
	require.NoError(t, err)
	o, err := NewOrgKeyProviders(noRows{}, dp, OrgKeyProvidersConfig{
		Enabled:      true,
		AWSPrincipal: optionsPrincipal,
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, o.Close()) })
	for i := range o.clouds {
		o.clouds[i].excluded = ""
		if o.clouds[i].cloud == pb.KeyProviderCloud_GCP {
			o.clouds[i].excluded = withoutGCP
		}
	}

	meta := o.Metadata()
	assert.True(t, meta.Enabled)
	require.Len(t, meta.Providers, 1)
	assert.Equal(t, pb.KeyProviderCloud_AWS, meta.Providers[0].Cloud)
	assert.Equal(t, []pb.KeyProviderCredentialForm_Enum{
		pb.KeyProviderCredentialForm_Role,
		pb.KeyProviderCredentialForm_AccessKey,
	}, meta.Providers[0].Forms)

	req := &NewOrgKeyProviderRequest{
		ID:      xdb.NewID(70),
		OrgID:   xdb.NewID(loadOrg),
		Name:    "own-kms",
		Cloud:   pb.KeyProviderCloud_GCP,
		KeyRing: "projects/acme/locations/global/keyRings/ca",
	}
	_, err = o.NewRow(t.Context(), req)
	require.ErrorIs(t, err, ErrInvalidKeyProvider)
	assert.EqualError(t, err, "the server takes no key provider of GCP: "+ErrInvalidKeyProvider.Error())
	// the reason of the build is for the operator, not for the org
	assert.NotContains(t, err.Error(), withoutGCP)

	req.Cloud, req.KeyRing, req.Region = pb.KeyProviderCloud_AWS, "", "us-west-2"
	row, err := o.NewRow(t.Context(), req)
	require.NoError(t, err)
	assert.Equal(t, pb.KeyProviderCloud_AWS, row.Cloud)
}
