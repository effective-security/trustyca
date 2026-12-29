package admin_test

import (
	"os"
	"path/filepath"

	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/cliflags"
	"github.com/effective-security/trustyca/internal/ctl/admin"
	"github.com/effective-security/trustyca/privpb"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
)

func testOrgKeyProvider() *pb.OrgKeyProvider {
	return &pb.OrgKeyProvider{
		ID:             "70",
		OrgID:          "5",
		Name:           "own-kms",
		Description:    "the KMS of the org",
		Cloud:          pb.KeyProviderCloud_AWS,
		Status:         pb.KeyProviderStatus_Active,
		AuthorityTypes: []pb.AuthorityType_Enum{pb.AuthorityType_Root, pb.AuthorityType_Issuing},
		Region:         "us-west-2",
		Identity:       "arn:aws:iam::123456789012:role/trustyca",
		ExternalID:     "0a1b2c3d",
		TrustPolicy:    "{\n  \"Version\": \"2012-10-17\"\n}",
		Manufacturer:   "AWSKMS",
		Model:          "kp-70",
		VerifiedAt:     "2026-01-02T00:00:00Z",
		CreatedAt:      "2026-01-01T00:00:00Z",
		UpdatedAt:      "2026-01-02T00:00:00Z",
	}
}

func (s *testSuiteGrpc) Test_KeyProviderCmd() {
	credentials := s.keyFile(`{"AccessKey": {"AccessKeyId": "AKIAAAAAAAAAAAAAAAAA", "SecretAccessKey": "test-secret"}}`)
	accessKey := &pb.KeyProviderCredentials{
		AccessKeyID:     "AKIAAAAAAAAAAAAAAAAA",
		SecretAccessKey: "test-secret",
	}
	s.MockAdmin.SetResponse(testOrgKeyProvider())
	register := &admin.KeyProviderRegisterCmd{
		Org: "5",
		AccountFlags: cliflags.AccountFlags{
			Name:        "own-kms",
			Description: "the KMS of the org",
			Cloud:       "AWS",
			Region:      "us-west-2",
			Types:       []string{"Root", "Issuing"},
		},
		CredentialFlags: cliflags.CredentialFlags{Credentials: credentials},
	}
	s.runPrinted(func() error { return register.Run(s.Ctl) }, &s.MockAdmin.Err)
	s.sentRequest(&privpb.RegisterKeyProviderRequest{
		OrgID:          "5",
		Name:           "own-kms",
		Description:    "the KMS of the org",
		Cloud:          pb.KeyProviderCloud_AWS,
		Region:         "us-west-2",
		AuthorityTypes: []pb.AuthorityType_Enum{pb.AuthorityType_Root, pb.AuthorityType_Issuing},
		Credentials:    accessKey,
	})
	s.NotContains(s.Out.String(), "test-secret")
	register.Types = []string{"Leaf"}
	s.EqualError(register.Run(s.Ctl), "invalid type: Leaf")
	register.Cloud = "Azure"
	s.EqualError(register.Run(s.Ctl), "invalid cloud: Azure")
	register.Cloud, register.Types, register.RoleARN = "GCP", nil, "arn"
	s.EqualError(register.Run(s.Ctl), "one of --role-arn and --credentials is allowed")

	verify := &admin.KeyProviderVerifyCmd{Org: "5", ID: "70"}
	s.Require().NoError(verify.Run(s.Ctl))
	s.sentRequest(&privpb.VerifyKeyProviderRequest{OrgID: "5", ID: "70"})

	update := &admin.KeyProviderUpdateCmd{Org: "5", ID: "70"}
	s.EqualError(update.Run(s.Ctl), "one of --role-arn and --credentials is required")
	update.RoleARN = "arn:aws:iam::123456789012:role/trustyca"
	s.Require().NoError(update.Run(s.Ctl))
	s.sentRequest(&privpb.UpdateKeyProviderRequest{
		OrgID:       "5",
		ID:          "70",
		Credentials: &pb.KeyProviderCredentials{RoleARN: "arn:aws:iam::123456789012:role/trustyca"},
	})

	s.MockAdmin.SetResponse(&pb.OrgKeyProvidersResponse{
		Providers: []*pb.OrgKeyProvider{testOrgKeyProvider()},
	})
	list := &admin.KeyProviderListCmd{Org: "5"}
	s.Out.Reset()
	s.Require().NoError(list.Run(s.Ctl))
	s.CapturePrint()
	s.sentRequest(&privpb.GetOrgKeyProvidersRequest{OrgID: "5"})

	s.MockAdmin.SetResponse(&emptypb.Empty{})
	remove := &admin.KeyProviderDeleteCmd{Org: "5", ID: "70"}
	s.Require().NoError(remove.Run(s.Ctl))
	s.sentRequest(&privpb.DeleteKeyProviderRequest{OrgID: "5", ID: "70"})

	s.MockAdmin.Err = httperror.NewGrpc(codes.PermissionDenied, "not an Owner")
	defer func() { s.MockAdmin.Err = nil }()
	for _, cmd := range []func() error{
		func() error { return verify.Run(s.Ctl) },
		func() error { return update.Run(s.Ctl) },
		func() error { return list.Run(s.Ctl) },
		func() error { return remove.Run(s.Ctl) },
	} {
		s.EqualError(cmd(), "forbidden: not an Owner")
	}

	// the provider of an import has the key of a URI
	imported := &admin.IssuerImportCmd{OrgScope: admin.OrgScope{Org: "5"}, Label: "l", Type: "Root", Certificate: credentials, KeyFile: credentials, KeyProvider: "own-kms"}
	s.EqualError(imported.Run(s.Ctl), "--key-provider requires --key-uri")
}

// keyFile writes the file of the credentials
func (s *testSuiteGrpc) keyFile(content string) string {
	fn := filepath.Join(s.T().TempDir(), "key.json")
	s.Require().NoError(os.WriteFile(fn, []byte(content), 0600))
	return fn
}

// sentRequest checks the last request the service received
func (s *testSuiteGrpc) sentRequest(want proto.Message) {
	s.T().Helper()
	s.True(proto.Equal(want, s.LastRequest()), "sent %T", s.LastRequest())
}
