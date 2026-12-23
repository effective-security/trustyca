package ca

import (
	"context"
	"regexp"
	"strings"
	"time"

	"github.com/aws/aws-sdk-go-v2/aws"
	awshttp "github.com/aws/aws-sdk-go-v2/aws/transport/http"
	"github.com/aws/aws-sdk-go-v2/credentials"
	"github.com/aws/aws-sdk-go-v2/service/sts"
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/cryptoprov"
)

const (
	// emulatedAccount is the account of every access key of a KMS emulator
	emulatedAccount = "000000000000"
	// arnAccountField is the index of the account in the fields of an ARN:
	// arn:partition:service:region:account:resource
	arnAccountField = 4
	// stsTimeout bounds a request to the STS
	stsTimeout = 10 * time.Second
)

// awsAccountRE is the ID of an AWS account
var awsAccountRE = regexp.MustCompile(`^[0-9]{12}$`)

// accountOf returns the ID of the AWS account the credentials sign in to: the
// one in the ARN of a role, or the one of the owner of an access key
func (o *OrgKeyProviders) accountOf(ctx context.Context, region string, creds *cryptoprov.AWSCredentials) (string, error) {
	var account string
	if creds.RoleARN != "" {
		fields := strings.Split(creds.RoleARN, ":")
		if len(fields) > arnAccountField {
			account = fields[arnAccountField]
		}
	} else {
		var err error
		account, err = o.cfg.Account(ctx, region, creds)
		if err != nil {
			return "", err
		}
	}
	if !awsAccountRE.MatchString(account) {
		return "", errors.New("the credentials have no AWS account")
	}
	return account, nil
}

// accessKeyAccount asks the STS of the region for the account of an access
// key. The request needs no permission in the account.
func accessKeyAccount(ctx context.Context, region string, creds *cryptoprov.AWSCredentials) (string, error) {
	return callerAccount(ctx, sts.Options{
		Region:      region,
		Credentials: credentials.NewStaticCredentialsProvider(creds.AccessKeyID, creds.SecretAccessKey, ""),
		HTTPClient:  awshttp.NewBuildableClient().WithTimeout(stsTimeout),
	})
}

// callerAccount returns the account of the credentials of the options
func callerAccount(ctx context.Context, opts sts.Options) (string, error) {
	res, err := sts.New(opts).GetCallerIdentity(ctx, &sts.GetCallerIdentityInput{})
	if err != nil {
		return "", errors.WithMessage(err, "unable to get the identity of the access key")
	}
	return aws.ToString(res.Account), nil
}

// emulatorAccount is accessKeyAccount for a KMS emulator
func emulatorAccount(context.Context, string, *cryptoprov.AWSCredentials) (string, error) {
	return emulatedAccount, nil
}
