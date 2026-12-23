package cliflags_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/cliflags"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestCredentialFlags(t *testing.T) {
	t.Parallel()
	const (
		roleARN    = "arn:aws:iam::123456789012:role/trustyca"
		secret     = "do-not-show-this-secret"
		serviceKey = `{"type": "service_account", "client_email": "ca@acme.iam.gserviceaccount.com", "private_key": "pem"}`
	)
	accessKey := &pb.KeyProviderCredentials{
		AccessKeyID:     "AKIAAAAAAAAAAAAAAAAA",
		SecretAccessKey: secret,
	}
	for name, tc := range map[string]struct {
		file string
		exp  *pb.KeyProviderCredentials
		err  string
	}{
		"aws cli": {
			file: `{"AccessKey": {"UserName": "ca", "AccessKeyId": "AKIAAAAAAAAAAAAAAAAA", "Status": "Active", "SecretAccessKey": "` + secret + `"}}`,
			exp:  accessKey,
		},
		"access key": {
			file: `{"AccessKeyId": "AKIAAAAAAAAAAAAAAAAA", "SecretAccessKey": "` + secret + `"}`,
			exp:  accessKey,
		},
		"service account": {
			file: serviceKey + "\n",
			exp:  &pb.KeyProviderCredentials{ServiceAccountKey: serviceKey},
		},
		"not json": {
			file: secret,
			err:  "the credentials are not a JSON file: ",
		},
		"half a key": {
			file: `{"SecretAccessKey": "` + secret + `"}`,
			err:  "the file has no AWS access key and no Google Cloud service account key: ",
		},
	} {
		t.Run(name, func(t *testing.T) {
			t.Parallel()
			fn := filepath.Join(t.TempDir(), "credentials.json")
			require.NoError(t, os.WriteFile(fn, []byte(tc.file), 0600))
			res, err := (&cliflags.CredentialFlags{Credentials: fn}).RequiredRequest()
			if tc.err != "" {
				assert.EqualError(t, err, tc.err+fn)
				return
			}
			require.NoError(t, err)
			assert.True(t, proto.Equal(tc.exp, res))
		})
	}

	res, err := (&cliflags.CredentialFlags{RoleARN: roleARN}).Request()
	require.NoError(t, err)
	assert.True(t, proto.Equal(&pb.KeyProviderCredentials{RoleARN: roleARN}, res))
	res, err = (&cliflags.CredentialFlags{}).Request()
	require.NoError(t, err)
	assert.Nil(t, res)
	_, err = (&cliflags.CredentialFlags{}).RequiredRequest()
	assert.EqualError(t, err, "one of --role-arn and --credentials is required")
	_, err = (&cliflags.CredentialFlags{RoleARN: roleARN, Credentials: "x"}).Request()
	assert.EqualError(t, err, "one of --role-arn and --credentials is allowed")
	_, err = (&cliflags.CredentialFlags{Credentials: filepath.Join(t.TempDir(), "missing")}).Request()
	assert.ErrorIs(t, err, os.ErrNotExist)
}

func TestParseKeyProvider(t *testing.T) {
	t.Parallel()
	cloud, err := cliflags.ParseCloud("aws")
	require.NoError(t, err)
	assert.Equal(t, pb.KeyProviderCloud_AWS, cloud)
	for _, val := range []string{"", "Azure"} {
		_, err = cliflags.ParseCloud(val)
		assert.EqualError(t, err, "invalid cloud: "+val)
	}
	types, err := cliflags.ParseAuthorityTypes([]string{"Root", "issuing"})
	require.NoError(t, err)
	assert.Equal(t, []pb.AuthorityType_Enum{pb.AuthorityType_Root, pb.AuthorityType_Issuing}, types)
	_, err = cliflags.ParseAuthorityTypes([]string{"Leaf"})
	assert.EqualError(t, err, "invalid type: Leaf")
}
