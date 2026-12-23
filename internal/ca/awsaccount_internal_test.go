package ca

import (
	"context"
	"io"
	"net/http"
	"net/http/httptest"
	"testing"

	"github.com/aws/aws-sdk-go-v2/aws"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// TestCallerAccount covers the request to the STS and its answers
func TestCallerAccount(t *testing.T) {
	t.Parallel()
	const secret = "do-not-show-this-secret"
	var code int
	var answer, request, authorization string
	srv := httptest.NewServer(http.HandlerFunc(func(w http.ResponseWriter, r *http.Request) {
		body, _ := io.ReadAll(r.Body)
		request, authorization = string(body), r.Header.Get("Authorization")
		w.Header().Set("Content-Type", "text/xml")
		w.WriteHeader(code)
		_, _ = io.WriteString(w, answer)
	}))
	defer srv.Close()
	opts := sts.Options{
		Region:       "us-west-2",
		BaseEndpoint: aws.String(srv.URL),
		Credentials:  credentials.NewStaticCredentialsProvider("AKIAAAAAAAAAAAAAAAAA", secret, ""),
	}

	code = http.StatusOK
	answer = `<GetCallerIdentityResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><GetCallerIdentityResult><Arn>arn:aws:iam::123456789012:user/x</Arn><UserId>AIDA</UserId><Account>123456789012</Account></GetCallerIdentityResult></GetCallerIdentityResponse>`
	account, err := callerAccount(t.Context(), opts)
	require.NoError(t, err)
	assert.Equal(t, "123456789012", account)
	assert.Contains(t, request, "Action=GetCallerIdentity")
	assert.Contains(t, authorization, "Credential=AKIAAAAAAAAAAAAAAAAA/")
	assert.NotContains(t, request+authorization, secret)

	code = http.StatusForbidden
	answer = `<ErrorResponse xmlns="https://sts.amazonaws.com/doc/2011-06-15/"><Error><Type>Sender</Type><Code>InvalidClientTokenId</Code><Message>The security token included in the request is invalid.</Message></Error></ErrorResponse>`
	_, err = callerAccount(t.Context(), opts)
	require.Error(t, err)
	assert.Equal(t, "InvalidClientTokenId", cloudCode(err))
	assert.True(t, IsProviderError(err))

	// no answer at all
	srv.Close()
	opts.RetryMaxAttempts = 1
	_, err = callerAccount(t.Context(), opts)
	require.Error(t, err)
	assert.Equal(t, noCloudCode, cloudCode(err))
	assert.True(t, IsProviderError(err))
	assert.False(t, IsProviderError(errors.New("invalid request")))
	assert.False(t, IsProviderError(nil))
}

func TestAccountOf(t *testing.T) {
	t.Parallel()
	key := &cryptoprov.AWSCredentials{AccessKeyID: "AKIA"}
	for name, tc := range map[string]struct {
		creds   *cryptoprov.AWSCredentials
		account string
		err     error
		want    string
		wantErr string
	}{
		"role":              {creds: &cryptoprov.AWSCredentials{RoleARN: "arn:aws:iam::123456789012:role/x"}, want: "123456789012"},
		"role in partition": {creds: &cryptoprov.AWSCredentials{RoleARN: "arn:aws-us-gov:iam::210987654321:role/a/b"}, want: "210987654321"},
		"role without one":  {creds: &cryptoprov.AWSCredentials{RoleARN: "arn:aws"}, wantErr: "no AWS account"},
		"access key":        {creds: key, account: "123456789012", want: "123456789012"},
		"no account":        {creds: key, wantErr: "no AWS account"},
		"refused":           {creds: key, err: errors.New("denied"), wantErr: "denied"},
	} {
		o := &OrgKeyProviders{
			cfg: OrgKeyProvidersConfig{
				Account: func(context.Context, string, *cryptoprov.AWSCredentials) (string, error) {
					return tc.account, tc.err
				},
			},
		}
		got, err := o.accountOf(t.Context(), "us-west-2", tc.creds)
		if tc.wantErr != "" {
			assert.ErrorContains(t, err, tc.wantErr, name)
			continue
		}
		assert.NoError(t, err, name)
		assert.Equal(t, tc.want, got, name)
	}
}
