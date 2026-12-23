package cliflags

import (
	"encoding/json"
	"os"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/x/fileutil/resolve"
)

// serviceAccountType is the type of a Google Cloud key file with the key of a
// service account
const serviceAccountType = "service_account"

// CredentialFlags are the credentials of a key provider of an org. A secret
// is read from a file and is never a flag: the arguments of a command are in
// the history of the shell and in the list of the processes.
type CredentialFlags struct {
	RoleARN     string `name:"role-arn" xor:"credentials" help:"the ARN of the AWS IAM role the service assumes, with the external ID and the trust policy of the provider"`
	Credentials string `xor:"credentials" help:"the JSON file of the credentials: the output of 'aws iam create-access-key', or the key file of a Google Cloud service account; delete the file after it is sent"`
}

// awsAccessKey is an access key as the AWS CLI prints it
type awsAccessKey struct {
	AccessKeyID     string `json:"AccessKeyId"`
	SecretAccessKey string
}

// Request returns the credentials as the API carries them, or nil when no
// flag is set. No error has the content of the file.
func (f *CredentialFlags) Request() (*pb.KeyProviderCredentials, error) {
	if f.RoleARN != "" && f.Credentials != "" {
		return nil, errors.New("one of --role-arn and --credentials is allowed")
	}
	if f.RoleARN != "" {
		return &pb.KeyProviderCredentials{
			RoleARN: f.RoleARN,
		}, nil
	}
	if f.Credentials == "" {
		return nil, nil
	}
	data, err := os.ReadFile(resolve.ExpandPath(f.Credentials))
	if err != nil {
		return nil, errors.WithMessage(err, "unable to read the credentials")
	}
	var doc struct {
		awsAccessKey
		AccessKey awsAccessKey
		Type      string `json:"type"`
	}
	err = json.Unmarshal(data, &doc)
	if err != nil {
		// the error of the decoder can quote the file
		return nil, errors.Errorf("the credentials are not a JSON file: %s", f.Credentials)
	}
	if doc.Type == serviceAccountType {
		return &pb.KeyProviderCredentials{
			ServiceAccountKey: strings.TrimSpace(string(data)),
		}, nil
	}
	key := doc.AccessKey
	if key.AccessKeyID == "" {
		key = doc.awsAccessKey
	}
	if key.AccessKeyID == "" || key.SecretAccessKey == "" {
		return nil, errors.Errorf("the file has no AWS access key and no Google Cloud service account key: %s", f.Credentials)
	}
	return &pb.KeyProviderCredentials{
		AccessKeyID:     key.AccessKeyID,
		SecretAccessKey: key.SecretAccessKey,
	}, nil
}

// RequiredRequest is Request for a command that replaces credentials
func (f *CredentialFlags) RequiredRequest() (*pb.KeyProviderCredentials, error) {
	res, err := f.Request()
	if err != nil {
		return nil, err
	}
	if res == nil {
		return nil, errors.New("one of --role-arn and --credentials is required")
	}
	return res, nil
}

// AccountFlags describe the cloud account of a new key provider
type AccountFlags struct {
	Name        string   `required:"" help:"the name of the key provider, unique in the org"`
	Description string   `help:"the description of the key provider"`
	Cloud       string   `required:"" help:"the cloud of the account: AWS|GCP"`
	Region      string   `help:"the region of an AWS account, e.g. us-west-2"`
	KeyRing     string   `help:"the key ring of a Google Cloud account: projects/{project}/locations/{location}/keyRings/{ring}"`
	Types       []string `name:"type" help:"the authority types whose keys the provider takes: Root|Intermediate|Issuing|Shaken|ShakenDelegated; every type when empty"`
}

// ParseCloud parses the required cloud of a key provider
func ParseCloud(val string) (pb.KeyProviderCloud_Enum, error) {
	cloud := pb.KeyProviderCloud_Unknown.Parse(val)
	if cloud == pb.KeyProviderCloud_Unknown {
		return cloud, errors.Errorf("invalid cloud: %s", val)
	}
	return cloud, nil
}

// ParseAuthorityTypes parses the authority types of a flag
func ParseAuthorityTypes(vals []string) ([]pb.AuthorityType_Enum, error) {
	types := make([]pb.AuthorityType_Enum, 0, len(vals))
	for _, val := range vals {
		typ, err := ParseRequiredAuthorityType(val)
		if err != nil {
			return nil, err
		}
		types = append(types, typ)
	}
	return types, nil
}
