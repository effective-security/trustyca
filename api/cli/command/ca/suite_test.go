package ca_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/cli/clisuite"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/stretchr/testify/suite"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

// PEM texts of the fixtures: the commands move them between the answers
// and the files, and do not parse them
const (
	testPEM     = "-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----\n"
	testRootPEM = "-----BEGIN CERTIFICATE-----\nMIIBroot\n-----END CERTIFICATE-----\n"
	testCSR     = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBrequest\n-----END CERTIFICATE REQUEST-----\n"
)

type testSuiteGrpc struct {
	clisuite.TestSuiteGrpc
}

// The suite is not parallel: parsing the CLI configuration sets
// process-wide logging and time formatting, Cli.AfterApply, and the gRPC
// suite replaces format.NowFunc for each test.
func TestRpc(t *testing.T) {
	suite.Run(t, new(testSuiteGrpc))
}

// runPrinted runs a command in the table and the JSON format, captures the
// output for the golden file, checks the request it sent, and checks the
// error of a failed call
func (s *testSuiteGrpc) runPrinted(run func() error, want proto.Message) {
	s.Require().NoError(run())
	s.CapturePrint()
	s.sent(want)

	s.Ctl.O = "json"
	s.Out.Reset()
	s.Require().NoError(run())
	s.CapturePrint()
	s.Ctl.O = ""

	s.MockCA.Err = httperror.NewGrpc(codes.PermissionDenied, "the caller is not an Admin of the org")
	defer func() { s.MockCA.Err = nil }()
	s.EqualError(run(), "forbidden: the caller is not an Admin of the org")
}

// sent checks the last request the CA received
func (s *testSuiteGrpc) sent(want proto.Message) {
	s.T().Helper()
	s.True(proto.Equal(want, s.LastRequest()), "sent %v", s.LastRequest())
}

// tempFile writes a file for the commands that read one
func (s *testSuiteGrpc) tempFile(name, content string) string {
	fn := filepath.Join(s.T().TempDir(), name)
	s.Require().NoError(os.WriteFile(fn, []byte(content), 0600))
	return fn
}

func testIssuer() *pb.Issuer {
	return &pb.Issuer{
		ID:           "10",
		OrgID:        "5",
		ProjectID:    "7",
		Label:        "issuing",
		Type:         pb.AuthorityType_Issuing,
		Status:       pb.IssuerStatus_Active,
		ParentID:     "1",
		SKID:         "0a1b2c",
		IKID:         "l1l1l1",
		SerialNumber: "1234567890",
		Subject:      "CN=Corp Issuing CA",
		Issuer:       "CN=Corp L1 CA",
		Sha256:       "ab12cd34",
		NotBefore:    "2026-01-01T00:00:00Z",
		NotAfter:     "2031-01-01T00:00:00Z",
		Certificate:  testPEM,
		KeyProvider:  "issuing",
		Config: &pb.IssuerConfig{
			AiaURL:               "http://localhost:8888/v1/cert/:ISSUER_ID",
			CrlURL:               "http://localhost:8888/v1/crl/:ISSUER_ID",
			OcspURL:              "http://localhost:8888/v1/ocspi/:ISSUER_ID",
			DelegatedOcspProfile: "ocsp",
			AllowedProfiles:      []string{"ocsp"},
		},
		CreatedAt: "2026-01-01T00:00:00Z",
		UpdatedAt: "2026-01-02T00:00:00Z",
	}
}

func testPendingIssuer() *pb.Issuer {
	return &pb.Issuer{
		ID:          "12",
		OrgID:       "5",
		ProjectID:   "7",
		Label:       "l2",
		Type:        pb.AuthorityType_Issuing,
		Status:      pb.IssuerStatus_Pending,
		Subject:     "CN=Corp L2 CA",
		KeyProvider: "issuing",
		Csr:         testCSR,
		CsrSha256:   "5e6f",
		CreatedAt:   "2026-01-01T00:00:00Z",
	}
}

func testProfile() *pb.CertProfile {
	return &pb.CertProfile{
		ID:          "20",
		OrgID:       "5",
		ProjectID:   "7",
		Label:       "server",
		IssuerLabel: "issuing",
		Template:    "server",
		Description: "TLS server certificate",
		Usages:      []string{"signing", "server auth"},
		Expiry:      "2160h",
		Backdate:    "30m",
		Status:      pb.ItemStatus_Active,
		CreatedAt:   "2026-01-01T00:00:00Z",
	}
}

func testCertificate() *pb.Certificate {
	return &pb.Certificate{
		ID:           "30",
		OrgID:        "5",
		ProjectID:    "7",
		SKID:         "ee00ee",
		IKID:         "0a1b2c",
		SerialNumber: "98765",
		NotBefore:    "2026-01-01T00:00:00Z",
		NotAfter:     "2026-04-01T00:00:00Z",
		Subject:      "CN=edge.example.com",
		Issuer:       "CN=Corp Issuing CA",
		Sha256:       "cafe01",
		Pem:          testPEM,
		Profile:      "server",
		Status:       pb.CertificateStatus_Active,
		CreatedAt:    "2026-01-01T00:00:00Z",
	}
}

// testCeremony is a ceremony that waits for its second approval
func testCeremony() *pb.Ceremony {
	return &pb.Ceremony{
		ID:          "60",
		OrgID:       "5",
		ProjectID:   "7",
		Type:        pb.CeremonyType_IssuerKey,
		Status:      pb.CeremonyStatus_Pending,
		Label:       "root",
		Description: "the root of the org",
		Digest:      "9f2c4e6a",
		Required:    2,
		Approvals: []*pb.CeremonyApproval{
			{
				Principal: "user:42",
				Email:     "alice@example.com",
				Decision:  pb.ApprovalDecision_Approved,
				Digest:    "9f2c4e6a",
				CreatedAt: "2026-03-01T10:00:00Z",
			},
		},
		RequestedBy: "42",
		Requester:   "alice@example.com",
		ExpiresAt:   "2026-03-08T10:00:00Z",
		CreatedAt:   "2026-03-01T10:00:00Z",
		UpdatedAt:   "2026-03-01T10:00:00Z",
	}
}
