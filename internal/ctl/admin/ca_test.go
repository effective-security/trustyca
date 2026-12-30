package admin_test

import (
	"encoding/pem"
	"os"
	"path/filepath"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/cliflags"
	"github.com/effective-security/trustyca/internal/ctl/admin"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xpki/v2/certutil"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/types/known/emptypb"
)

// the profile catalog of the dev configuration: the files a profile is
// registered from
const templatesDir = "../../../etc/dev/profiles"

// PEM texts of the fixtures: the commands move them between the answers
// and the files, and do not parse them
const (
	testPEM     = "-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----\n"
	testRootPEM = "-----BEGIN CERTIFICATE-----\nMIIBroot\n-----END CERTIFICATE-----\n"
	testCSR     = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBrequest\n-----END CERTIFICATE REQUEST-----\n"
)

func ctlIssuer() *pb.Issuer {
	return &pb.Issuer{
		ID:           "10",
		OrgID:        "5",
		Label:        "issuing",
		Type:         pb.AuthorityType_Issuing,
		Status:       pb.IssuerStatus_Active,
		ParentID:     "1",
		SKID:         "0a1b2c",
		IKID:         "l1l1l1",
		SerialNumber: "1234567890",
		Subject:      "CN=Corp Issuing CA",
		Issuer:       "CN=Test Level 1 CA",
		Sha256:       "ab12cd34",
		NotBefore:    "2026-01-01T00:00:00Z",
		NotAfter:     "2031-01-01T00:00:00Z",
		Certificate:  testPEM,
		KeyProvider:  "inmem",
		Config: &pb.IssuerConfig{
			AiaURL:               "http://localhost:8880/v1/cert/${ISSUER_ID}",
			CrlURL:               "http://localhost:8880/v1/crl/${ISSUER_ID}",
			OcspURL:              "http://localhost:8880/v1/ocspi/${ISSUER_ID}",
			CrlExpiry:            "48h",
			OcspExpiry:           "1h",
			DelegatedOcspProfile: "ocsp",
			AllowedProfiles:      []string{"ocsp"},
		},
		CrlNumber: "3",
		CrlSign:   true,
		CreatedAt: "2026-01-01T00:00:00Z",
		UpdatedAt: "2026-01-02T00:00:00Z",
	}
}

func ctlSummary() *pb.SummaryResponse {
	return &pb.SummaryResponse{
		At: "2026-03-01T00:00:00Z",
		Issuers: []*pb.IssuerStatusCount{
			{Status: pb.IssuerStatus_Pending, Count: 1},
			{Status: pb.IssuerStatus_Active, Count: 3},
			{Status: pb.IssuerStatus_Archived},
			{Status: pb.IssuerStatus_Destroyed},
		},
		Certificates: []*pb.CertificateStatusCount{
			{Status: pb.CertificateStatus_Active, Count: 120},
			{Status: pb.CertificateStatus_Expired, Count: 40},
			{Status: pb.CertificateStatus_Revoked, Count: 2},
		},
		Expiring: []*pb.ExpiryBucket{
			{Days: 7, Count: 1},
			{Days: 30, Count: 5},
			{Days: 90, Count: 17},
		},
		Crls: &pb.CrlCounts{
			Issuers: 3,
			Current: 1,
			Due:     1,
			Overdue: 1,
		},
	}
}

// ctlParentIssuer is the intermediate CA of another org, as the support
// list of every org shows it
func ctlParentIssuer() *pb.Issuer {
	return &pb.Issuer{
		ID:       "1",
		OrgID:    "4",
		Label:    "l1",
		Type:     pb.AuthorityType_Intermediate,
		Status:   pb.IssuerStatus_Active,
		SKID:     "l1l1l1",
		Subject:  "CN=Test Level 1 CA",
		NotAfter: "2031-01-01T00:00:00Z",
		Config: &pb.IssuerConfig{
			AllowedProfiles: []string{"ocsp", "issuing_ca"},
		},
	}
}

func ctlProfile(label, issuer string) *pb.CertProfile {
	return &pb.CertProfile{
		ID:                "20",
		OrgID:             "5",
		Label:             label,
		IssuerLabel:       issuer,
		Description:       "TLS server certificate",
		Usages:            []string{"signing", "server auth"},
		Expiry:            "2160h",
		Backdate:          "30m",
		AllowedExtensions: []string{"2.5.29.17"},
		Status:            pb.ItemStatus_Active,
		CreatedAt:         "2026-01-01T00:00:00Z",
	}
}

func ctlCertificate() *pb.Certificate {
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
		Profile:      "server",
		Pem:          testPEM,
		Label:        "edge-1",
		Metadata:     map[string]string{"requester": "ci"},
		Status:       pb.CertificateStatus_Active,
		CreatedAt:    "2026-01-01T00:00:00Z",
	}
}

func ctlCrl() *pb.Crl {
	return &pb.Crl{
		ID:         "40",
		OrgID:      "5",
		IssuerID:   "10",
		IKID:       "0a1b2c",
		Number:     "4",
		ThisUpdate: "2026-01-02T00:00:00Z",
		NextUpdate: "2026-01-04T00:00:00Z",
		Issuer:     "CN=Corp Issuing CA",
		Pem:        "-----BEGIN X509 CRL-----\nMIIBcrl\n-----END X509 CRL-----\n",
	}
}

// runPrinted runs a command in the table and the JSON format, captures the
// output for the golden file, and checks the error of a failed call
func (s *testSuiteGrpc) runPrinted(run func() error, errOf *error) {
	err := run()
	s.Require().NoError(err)
	s.CapturePrint()

	s.Ctl.O = "json"
	s.Out.Reset()
	err = run()
	s.Require().NoError(err)
	s.CapturePrint()
	s.Ctl.O = ""

	*errOf = httperror.NewGrpc(codes.Unknown, "request failed")
	defer func() { *errOf = nil }()
	err = run()
	s.EqualError(err, "unexpected: request failed")
}

// tempPEM writes a PEM file for the commands that read one
func (s *testSuiteGrpc) tempPEM(name string) string {
	fn := filepath.Join(s.T().TempDir(), name)
	s.Require().NoError(os.WriteFile(fn, []byte(testPEM), 0600))
	return fn
}

func (s *testSuiteGrpc) Test_IssuerListCmd() {
	s.MockAdmin.SetResponse(&pb.IssuersResponse{
		Issuers:  []*pb.Issuer{ctlIssuer(), ctlParentIssuer()},
		NextPage: &pb.NextPage{Cursor: "next-cursor"},
	})
	cmd := &admin.IssuerListCmd{Status: "Active", Type: "Issuing", IDs: []string{"10"}, IKIDs: []string{"0a1b2c"}, PageFlags: cliflags.PageFlags{Limit: 10}}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)

	s.EqualError((&admin.IssuerListCmd{Status: "Nope"}).Run(s.Ctl), "invalid status: Nope")
	s.EqualError((&admin.IssuerListCmd{Type: "Nope"}).Run(s.Ctl), "invalid type: Nope")
}

func (s *testSuiteGrpc) Test_IssuerGetCmd() {
	s.MockAdmin.SetResponse(ctlIssuer())
	cmd := &admin.IssuerGetCmd{OrgScope: admin.OrgScope{Org: "5"}, ID: "10"}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)

	// a pending issuer prints its CSR
	pending := ctlIssuer()
	pending.Status = pb.IssuerStatus_Pending
	pending.Certificate = ""
	pending.Csr = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBcsr\n-----END CERTIFICATE REQUEST-----\n"
	s.MockAdmin.SetResponse(pending)
	s.Out.Reset()
	s.Require().NoError((&admin.IssuerGetCmd{OrgScope: admin.OrgScope{Org: "5"}, Label: "issuing"}).Run(s.Ctl))
	s.CapturePrint()

	s.EqualError((&admin.IssuerGetCmd{OrgScope: admin.OrgScope{Org: "5"}}).Run(s.Ctl), "issuer ID, label or key identifier is required")
}

func (s *testSuiteGrpc) Test_IssuerRegisterCmd() {
	s.MockAdmin.SetResponse(ctlIssuer())
	cmd := &admin.IssuerRegisterCmd{
		OrgScope:     admin.OrgScope{Org: "5"},
		Label:        "issuing",
		Type:         "Issuing",
		SubjectFlags: cliflags.SubjectFlags{CN: "Corp Issuing CA", Organization: "Corp", Country: "US"},
		KeyFlags:     cliflags.KeyFlags{KeyAlgo: "ECDSA", KeySize: 384},
		Parent:       "1",
		Profile:      "issuing_ca",
		Replace:      "101",
		IssuerSettings: cliflags.IssuerSettings{
			CrlURL:          "http://localhost:8880/v1/crl/${ISSUER_ID}",
			AllowedProfiles: []string{"ocsp"},
		},
	}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)
	s.Equal("101", s.LastRequest().(*privpb.RegisterIssuerRequest).ReplaceID)

	s.EqualError((&admin.IssuerRegisterCmd{Label: "root", Type: "Nope"}).Run(s.Ctl), "invalid type: Nope")
	s.EqualError((&admin.IssuerRegisterCmd{Label: "root"}).Run(s.Ctl), "type is required")
	s.EqualError((&admin.IssuerRegisterCmd{Label: "root", Type: "Root"}).Run(s.Ctl), "subject is required: --cn")
}

func (s *testSuiteGrpc) Test_IssuerImportCmd() {
	s.MockAdmin.SetResponse(ctlIssuer())
	cert := s.tempPEM("issuer.pem")
	key := s.tempPEM("issuer.key")
	cmd := &admin.IssuerImportCmd{
		OrgScope:    admin.OrgScope{Org: "5"},
		Label:       "imported",
		Type:        "Issuing",
		Certificate: cert,
		KeyFile:     key,
		Replace:     "101",
	}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)
	s.Equal("101", s.LastRequest().(*privpb.ImportIssuerRequest).ReplaceID)

	cmd.KeyURI = "pkcs11:id=1"
	s.EqualError(cmd.Run(s.Ctl), "one of --key-uri and --key-file is required")
	cmd.KeyFile = ""
	cmd.Intermediates = filepath.Join(s.T().TempDir(), "missing.pem")
	s.ErrorContains(cmd.Run(s.Ctl), "unable to read the intermediates")
	s.EqualError((&admin.IssuerImportCmd{Label: "x", Type: "Nope"}).Run(s.Ctl), "invalid type: Nope")
	s.EqualError((&admin.IssuerImportCmd{Label: "x"}).Run(s.Ctl), "type is required")
}

func (s *testSuiteGrpc) Test_IssuerActivateCmd() {
	s.MockAdmin.SetResponse(ctlIssuer())
	cmd := &admin.IssuerActivateCmd{Org: "5", Project: "7", ID: "10", Certificate: s.tempPEM("signed.pem"), Root: s.tempPEM("root.pem"), Replace: "101"}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)
	s.Equal("101", s.LastRequest().(*privpb.ActivateIssuerRequest).ReplaceID)

	cmd.Certificate = filepath.Join(s.T().TempDir(), "missing.pem")
	s.ErrorContains(cmd.Run(s.Ctl), "unable to read the certificate")

	// the digest the people of the signing tier gave is compared before the
	// request, in the form they wrote it
	cmd.Certificate = s.tempPEM("signed.pem")
	cmd.Sha256 = "ab12"
	s.ErrorContains(cmd.Run(s.Ctl), "unable to parse the certificate", "a digest needs a certificate to compare")
	signed := testutils.NewTestCA(s.T(), "Signed Sub", nil)
	cmd.Certificate = filepath.Join(s.T().TempDir(), "sub.pem")
	s.Require().NoError(os.WriteFile(cmd.Certificate, []byte(testutils.CertPEM(signed.Cert)), 0600))
	digest := certutil.SHA256Hex(signed.Cert.Raw)
	s.EqualError(cmd.Run(s.Ctl), "the SHA-256 of the certificate does not match: the file has "+digest)
	cmd.Sha256 = strings.ToUpper(digest[:32]) + ":" + digest[32:]
	s.Require().NoError(cmd.Run(s.Ctl))
}

// ctlPendingIssuer is an issuer that waits for its certificate, with its
// request
func ctlPendingIssuer() *pb.Issuer {
	return &pb.Issuer{
		ID:          "11",
		OrgID:       "5",
		ProjectID:   "7",
		Label:       "issuing",
		Type:        pb.AuthorityType_Issuing,
		Status:      pb.IssuerStatus_Pending,
		SKID:        "0a1b2c",
		Subject:     "CN=Corp Issuing CA",
		Csr:         testCSR,
		CsrSha256:   "5e9d11a0",
		KeyProvider: "kms",
		CreatedAt:   "2026-01-01T00:00:00Z",
		UpdatedAt:   "2026-01-01T00:00:00Z",
	}
}

func (s *testSuiteGrpc) Test_IssuerRequestCmd() {
	s.MockAdmin.SetResponse(ctlPendingIssuer())
	var out string
	// a file that exists is never replaced: every run writes its own
	run := func() error {
		out = filepath.Join(s.T().TempDir(), "issuing.csr")
		return (&admin.IssuerRequestCmd{Org: "5", Project: "7", ID: "11", Out: out}).Run(s.Ctl)
	}
	s.runPrinted(run, &s.MockAdmin.Err)
	_, err := os.Stat(out)
	s.ErrorIs(err, os.ErrNotExist, "a request that failed writes no file")

	s.Require().NoError(run())
	written, err := os.ReadFile(out)
	s.Require().NoError(err)
	s.Equal(testCSR, string(written))
	s.Contains(s.Out.String(), "Request SHA-256")
	s.Contains(s.Out.String(), "5e9d11a0")

	cmd := &admin.IssuerRequestCmd{Org: "5", ID: "11", Out: out}
	s.EqualError(cmd.Run(s.Ctl), "file exists and is not replaced: "+out)
	written, err = os.ReadFile(out)
	s.Require().NoError(err)
	s.Equal(testCSR, string(written), "the file is kept")

	// an issuer that has its certificate has no request to take anywhere
	cmd.Out = filepath.Join(s.T().TempDir(), "active.csr")
	s.MockAdmin.SetResponse(ctlIssuer())
	s.EqualError(cmd.Run(s.Ctl), "issuer 10 is not pending: it has no certificate request")
	s.MockAdmin.SetResponse(ctlPendingIssuer())
	cmd.Project = "8"
	s.EqualError(cmd.Run(s.Ctl), "issuer 11 is not of the project 8")
	_, err = os.Stat(cmd.Out)
	s.ErrorIs(err, os.ErrNotExist)
}

func (s *testSuiteGrpc) Test_IssuerSignCmd() {
	answer := &pb.IssuerCertificateResponse{
		Certificate:   ctlCertificate(),
		Intermediates: testPEM,
		Root:          testRootPEM,
		RequestSha256: "5e9d11a0",
	}
	s.MockAdmin.SetResponse(answer)
	request := filepath.Join(s.T().TempDir(), "issuing.csr")
	s.Require().NoError(os.WriteFile(request, []byte(testCSR), 0600))
	var cmd *admin.IssuerSignCmd
	// the files of a signing step are never replaced: every run writes its
	// own
	run := func() error {
		dir := s.T().TempDir()
		cmd = &admin.IssuerSignCmd{
			Org:           "5",
			Project:       "7",
			Issuer:        "10",
			Profile:       "issuing_ca",
			Request:       request,
			Sha256:        "5E:9D:11:A0",
			NotAfter:      "2030-01-01T00:00:00Z",
			Label:         "tenant issuing CA",
			Certificate:   filepath.Join(dir, "issuing.pem"),
			Intermediates: filepath.Join(dir, "issuing.chain.pem"),
			Root:          filepath.Join(dir, "issuing.root.pem"),
		}
		return cmd.Run(s.Ctl)
	}
	s.runPrinted(run, &s.MockAdmin.Err)
	_, err := os.Stat(cmd.Certificate)
	s.ErrorIs(err, os.ErrNotExist, "a signing that failed writes no file")

	s.Require().NoError(run())
	for path, exp := range map[string]string{
		cmd.Certificate:   testPEM,
		cmd.Intermediates: testPEM,
		cmd.Root:          testRootPEM,
	} {
		written, err := os.ReadFile(path)
		s.Require().NoError(err)
		s.Equal(exp, string(written), path)
	}
	s.Contains(s.Out.String(), "Request SHA-256")
	s.Contains(s.Out.String(), "Certificate SHA-256")

	// nothing is signed for a file that cannot be written
	for _, exists := range []string{cmd.Certificate, cmd.Intermediates, cmd.Root} {
		dir := s.T().TempDir()
		again := *cmd
		again.Certificate = filepath.Join(dir, "issuing.pem")
		again.Intermediates = filepath.Join(dir, "issuing.chain.pem")
		again.Root = filepath.Join(dir, "issuing.root.pem")
		switch exists {
		case cmd.Certificate:
			again.Certificate = exists
		case cmd.Intermediates:
			again.Intermediates = exists
		default:
			again.Root = exists
		}
		s.EqualError(again.Run(s.Ctl), "file exists and is not replaced: "+exists)
	}

	// the root signed: nothing is between the certificate and the root, and
	// the file of the activation is empty
	answer.Intermediates = ""
	s.MockAdmin.SetResponse(answer)
	s.Require().NoError(run())
	written, err := os.ReadFile(cmd.Intermediates)
	s.Require().NoError(err)
	s.Empty(written)

	s.MockAdmin.SetResponse(&pb.IssuerCertificateResponse{})
	s.EqualError(run(), "the answer has no certificate")
	cmd.Request = filepath.Join(s.T().TempDir(), "missing.csr")
	s.ErrorContains(cmd.Run(s.Ctl), "unable to read the certificate request")
}

func (s *testSuiteGrpc) Test_IssuerDeleteCmd() {
	s.MockAdmin.SetResponse(&emptypb.Empty{})
	cmd := &admin.IssuerDeleteCmd{Org: "5", Project: "7", ID: "11"}
	s.Require().NoError(cmd.Run(s.Ctl))
	s.Empty(s.Out.String())

	s.MockAdmin.Err = errors.New("something happened")
	defer func() { s.MockAdmin.Err = nil }()
	s.EqualError(cmd.Run(s.Ctl), "unexpected: something happened")
}

func (s *testSuiteGrpc) Test_IssuerArchiveDestroyCmd() {
	archived := ctlIssuer()
	archived.Status = pb.IssuerStatus_Archived
	s.MockAdmin.SetResponse(archived)
	cmd := &admin.IssuerArchiveCmd{Org: "5", Project: "7", ID: "10"}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)

	destroyed := ctlIssuer()
	destroyed.Status = pb.IssuerStatus_Destroyed
	s.MockAdmin.SetResponse(destroyed)
	destroy := &admin.IssuerDestroyCmd{Org: "5", ID: "10"}
	s.runPrinted(func() error { return destroy.Run(s.Ctl) }, &s.MockAdmin.Err)
	want := &privpb.UpdateIssuerRequest{OrgID: "5", ID: "10", Status: pb.IssuerStatus_Destroyed}
	s.True(proto.Equal(want, s.LastRequest()), s.LastRequest())
	destroy.LeaveKey, want.LeaveKey = true, true
	s.Require().NoError(destroy.Run(s.Ctl))
	s.True(proto.Equal(want, s.LastRequest()), s.LastRequest())
}

func (s *testSuiteGrpc) Test_UnfilteredProfileRequests() {
	s.MockAdmin.SetResponse(&pb.ProfilesResponse{})
	s.Require().NoError((&admin.ProfileListCmd{}).Run(s.Ctl))
	s.True(proto.Equal(&privpb.ListProfilesRequest{}, s.LastRequest()))

	s.MockAdmin.SetResponse(&pb.ProfileTemplatesResponse{})
	s.Require().NoError((&admin.ProfileTemplatesCmd{}).Run(s.Ctl))
	s.True(proto.Equal(&privpb.GetProfileTemplatesRequest{}, s.LastRequest()))
}

func (s *testSuiteGrpc) Test_ProfileListCmd() {
	s.MockAdmin.SetResponse(&pb.ProfilesResponse{
		Profiles: []*pb.CertProfile{ctlProfile("server", "issuing"), ctlProfile("ocsp", "*")},
		NextPage: &pb.NextPage{Cursor: "next-profile"},
	})
	cmd := &admin.ProfileListCmd{OrgFilter: admin.OrgFilter{Org: "5"}, Issuer: "issuing", IDs: []string{"20"}, Labels: []string{"peer"}}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)
}

func (s *testSuiteGrpc) Test_ProfileGetCmd() {
	s.MockAdmin.SetResponse(ctlProfile("server", "issuing"))
	cmd := &admin.ProfileGetCmd{OrgScope: admin.OrgScope{Org: "5"}, Label: "server"}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)

	s.EqualError((&admin.ProfileGetCmd{OrgScope: admin.OrgScope{Org: "5"}}).Run(s.Ctl), "profile ID or label is required")
}

func (s *testSuiteGrpc) Test_ProfileRegisterCmd() {
	s.MockAdmin.SetResponse(ctlProfile("server", "issuing"))
	cmd := &admin.ProfileRegisterCmd{
		OrgScope: admin.OrgScope{Org: "5"},
		File:     filepath.Join(templatesDir, "server.yaml"),
		Issuer:   "issuing",
	}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)

	// the template binds to no issuer
	cmd.Issuer = ""
	s.EqualError(cmd.Run(s.Ctl), "profile server: the issuer label is required: issuer_label of the file, or --issuer")
	// a file is registered as it is written
	cmd.Issuer = "issuing"
	cmd.Expiry = "24h"
	s.EqualError(cmd.Run(s.Ctl), "--description and --expiry change the copy of a template: edit the file instead")
	s.EqualError((&admin.ProfileRegisterCmd{OrgScope: admin.OrgScope{Org: "5"}}).Run(s.Ctl), "the profile file or the template is required: --file or --template")

	// the copy of a template of the catalog of the server
	copied := ctlProfile("web", "issuing")
	copied.Template = "server"
	s.MockAdmin.SetResponse(copied)
	fromTemplate := &admin.ProfileRegisterCmd{
		OrgScope: admin.OrgScope{Org: "5", Project: "201"},
		Template: "server",
		Label:    "web",
		Issuer:   "issuing",
		Expiry:   "2160h",
	}
	s.runPrinted(func() error { return fromTemplate.Run(s.Ctl) }, &s.MockAdmin.Err)
	// the OCSP template binds to any issuer
	s.MockAdmin.SetResponse(ctlProfile("ocsp", "*"))
	s.Require().NoError((&admin.ProfileRegisterCmd{OrgScope: admin.OrgScope{Org: "5"}, File: filepath.Join(templatesDir, "ocsp.yaml")}).Run(s.Ctl))

	s.ErrorContains((&admin.ProfileRegisterCmd{File: filepath.Join(s.T().TempDir(), "missing.yaml")}).Run(s.Ctl), "unable to read profile missing")
	broken := filepath.Join(s.T().TempDir(), "broken.yaml")
	s.Require().NoError(os.WriteFile(broken, []byte("expiry: 1h\n"), 0600))
	s.EqualError((&admin.ProfileRegisterCmd{File: broken, Label: "nope"}).Run(s.Ctl), "profile nope: invalid profile: no usages specified")
}

func (s *testSuiteGrpc) Test_ProfileTemplatesCmd() {
	s.MockAdmin.SetResponse(&pb.ProfileTemplatesResponse{
		Templates: []*pb.CertProfile{
			{
				Label:       "issuing_ca",
				Description: "Issuing CA, signs end-entity certificates",
				Usages:      []string{"cert sign", "crl sign"},
				Expiry:      "43800h0m0s",
				CAConstraint: &pb.CAConstraint{
					IsCA: true,
				},
			},
			{
				Label:       "ocsp",
				IssuerLabel: "*",
				Description: "Delegated OCSP responder certificate",
				Usages:      []string{"digital signature", "ocsp signing"},
				Expiry:      "168h0m0s",
				OcspNoCheck: true,
			},
		},
	})
	cmd := &admin.ProfileTemplatesCmd{Org: "5"}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)
}

func (s *testSuiteGrpc) Test_ProfileDeleteCmd() {
	s.MockAdmin.SetResponse(&emptypb.Empty{})
	cmd := &admin.ProfileDeleteCmd{Org: "5", Project: "7", ID: "20"}
	s.Require().NoError(cmd.Run(s.Ctl))
	s.Empty(s.Out.String())

	s.MockAdmin.Err = errors.New("something happened")
	defer func() { s.MockAdmin.Err = nil }()
	s.EqualError(cmd.Run(s.Ctl), "unexpected: something happened")
}

func (s *testSuiteGrpc) Test_RootCmds() {
	root := &pb.RootCertificate{
		ID:        "50",
		SKID:      "r00t",
		NotBefore: "2020-01-01T00:00:00Z",
		NotAfter:  "2040-01-01T00:00:00Z",
		Subject:   "CN=Test Org Root CA",
		Sha256:    "beef",
		Trust:     pb.Trust_Private,
		Pem:       testPEM,
		CreatedAt: "2026-01-01T00:00:00Z",
	}
	s.MockAdmin.SetResponse(&pb.RootsResponse{Roots: []*pb.RootCertificate{root}})
	list := &admin.RootListCmd{}
	s.runPrinted(func() error { return list.Run(s.Ctl) }, &s.MockAdmin.Err)

	s.MockAdmin.SetResponse(root)
	register := &admin.RootRegisterCmd{Org: "5", Certificate: s.tempPEM("root.pem"), Trust: "Private"}
	s.runPrinted(func() error { return register.Run(s.Ctl) }, &s.MockAdmin.Err)

	register.Trust = "Nope"
	s.EqualError(register.Run(s.Ctl), "invalid trust: Nope")
	register.Trust = ""
	register.Certificate = filepath.Join(s.T().TempDir(), "missing.pem")
	s.ErrorContains(register.Run(s.Ctl), "unable to read the certificate")
}

func (s *testSuiteGrpc) Test_CertListCmd() {
	s.MockAdmin.SetResponse(&pb.CertificatesResponse{Certificates: []*pb.Certificate{ctlCertificate()}})
	cmd := &admin.CertListCmd{Org: "5", IKID: "0a1b2c", Status: "Active"}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)

	s.EqualError((&admin.CertListCmd{Status: "Nope"}).Run(s.Ctl), "invalid status: Nope")
}

func (s *testSuiteGrpc) Test_CertGetCmd() {
	s.MockAdmin.SetResponse(&pb.CertificateResponse{Certificate: ctlCertificate()})
	cmd := &admin.CertGetCmd{Org: "5", CertSelector: admin.CertSelector{IKID: "0a1b2c", Serial: "98765"}}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)

	s.EqualError((&admin.CertGetCmd{Org: "5"}).Run(s.Ctl), "certificate ID, --skid, --sha256 or --ikid with --serial is required")
	s.EqualError((&admin.CertGetCmd{Org: "5", CertSelector: admin.CertSelector{IKID: "0a1b2c"}}).Run(s.Ctl), "--ikid and --serial are used together")
}

func (s *testSuiteGrpc) Test_CertRevokeCmd() {
	s.MockAdmin.SetResponse(&pb.RevokedCertificateResponse{Revoked: &pb.RevokedCertificate{
		Certificate: ctlCertificate(),
		RevokedAt:   "2026-02-01T00:00:00Z",
		Reason:      pb.ReasonCode_KeyCompromise,
		ReasonText:  "leaked",
	}})
	cmd := &admin.CertRevokeCmd{OrgScope: admin.OrgScope{Org: "5"}, CertSelector: admin.CertSelector{ID: "30"}, Reason: "KeyCompromise", ReasonText: "leaked"}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)

	s.Require().NoError((&admin.CertRevokeCmd{OrgScope: admin.OrgScope{Org: "5"}, CertSelector: admin.CertSelector{ID: "30"}, Reason: "Unspecified"}).Run(s.Ctl))
	s.EqualError((&admin.CertRevokeCmd{OrgScope: admin.OrgScope{Org: "5"}, CertSelector: admin.CertSelector{ID: "30"}, Reason: "Nope"}).Run(s.Ctl), "invalid reason: Nope")
	s.EqualError((&admin.CertRevokeCmd{OrgScope: admin.OrgScope{Org: "5"}, CertSelector: admin.CertSelector{Sha256: "cafe01"}}).Run(s.Ctl), "a revocation names the certificate by ID, --skid or --ikid with --serial")
	s.EqualError((&admin.CertRevokeCmd{OrgScope: admin.OrgScope{Org: "5"}}).Run(s.Ctl), "certificate ID, --skid, --sha256 or --ikid with --serial is required")
}

func (s *testSuiteGrpc) Test_CrlCmds() {
	s.MockAdmin.SetResponse(&pb.CrlResponse{Crl: ctlCrl()})
	get := &admin.CrlGetCmd{Org: "5", IKID: "0a1b2c"}
	s.runPrinted(func() error { return get.Run(s.Ctl) }, &s.MockAdmin.Err)

	s.MockAdmin.SetResponse(&pb.CrlsResponse{Crls: []*pb.Crl{ctlCrl()}})
	publish := &admin.CrlPublishCmd{Org: "5", IKID: "0a1b2c", Force: true}
	s.runPrinted(func() error { return publish.Run(s.Ctl) }, &s.MockAdmin.Err)

	// the CRL is written for another tier to import; a file is never
	// replaced, and none is left by a failed call
	s.MockAdmin.SetResponse(&pb.CrlResponse{Crl: ctlCrl()})
	dir := s.T().TempDir()
	out := filepath.Join(dir, "issuing.crl.pem")
	get.Out = out
	s.Require().NoError(get.Run(s.Ctl))
	written, err := os.ReadFile(out)
	s.Require().NoError(err)
	s.Equal(ctlCrl().Pem, string(written))
	s.EqualError(get.Run(s.Ctl), "file exists and is not replaced: "+out)
	s.MockAdmin.Err = httperror.NewGrpc(codes.NotFound, "CRL not found")
	get.Out = filepath.Join(dir, "missing.crl.pem")
	s.EqualError(get.Run(s.Ctl), "not_found: CRL not found")
	s.NoFileExists(get.Out)
	s.MockAdmin.Err = nil
}

func (s *testSuiteGrpc) Test_CrlImportCmd() {
	dir := s.T().TempDir()
	der := []byte{0x30, 0x03, 0x02, 0x01, 0x05}
	crlPEM := string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
	pemFile := filepath.Join(dir, "l1.crl.pem")
	s.Require().NoError(os.WriteFile(pemFile, []byte(crlPEM), 0600))
	derFile := filepath.Join(dir, "l1.crl")
	s.Require().NoError(os.WriteFile(derFile, der, 0600))

	imported := ctlCrl()
	imported.Issuer = "CN=Corp Offline L1"
	s.MockAdmin.SetResponse(&pb.CrlResponse{Crl: imported})
	cmd := &admin.CrlImportCmd{Org: "5", File: pemFile}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)
	s.True(proto.Equal(&privpb.ImportCrlRequest{
		OrgID: "5",
		Crl:   strings.TrimSpace(crlPEM),
	}, s.LastRequest()), s.LastRequest())

	// a DER file, as a CRL distribution point serves it, is sent as PEM
	cmd.File = derFile
	s.Require().NoError(cmd.Run(s.Ctl))
	s.True(proto.Equal(&privpb.ImportCrlRequest{
		OrgID: "5",
		Crl:   crlPEM,
	}, s.LastRequest()), s.LastRequest())

	cmd.File = filepath.Join(dir, "missing.crl")
	s.ErrorContains(cmd.Run(s.Ctl), "unable to read the CRL")
	text := filepath.Join(dir, "notes.txt")
	s.Require().NoError(os.WriteFile(text, []byte("not a CRL"), 0600))
	cmd.File = text
	s.EqualError(cmd.Run(s.Ctl), "the file is not a CRL in PEM or DER: "+text)
	empty := filepath.Join(dir, "empty.crl")
	s.Require().NoError(os.WriteFile(empty, nil, 0600))
	cmd.File = empty
	s.EqualError(cmd.Run(s.Ctl), "the file is not a CRL in PEM or DER: "+empty)
}

func (s *testSuiteGrpc) Test_KeyProvidersCmd() {
	s.MockAdmin.SetResponse(&pb.KeyProvidersResponse{
		Providers: []*pb.KeyProvider{
			{
				Name:           "issuing",
				Description:    "KMS of the issuing authorities",
				Kind:           pb.KeyProviderKind_KMS,
				Manufacturer:   "AWSKMS",
				AuthorityTypes: []pb.AuthorityType_Enum{pb.AuthorityType_Issuing, pb.AuthorityType_Shaken},
			},
			{
				Name:         "inmem",
				Kind:         pb.KeyProviderKind_Software,
				Manufacturer: "inmem",
			},
		},
	})
	cmd := &admin.KeyProvidersCmd{
		OrgFilter: admin.OrgFilter{Org: "5", Project: "201"},
		Type:      "issuing",
	}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)

	cmd.Type = "Leaf"
	s.EqualError(cmd.Run(s.Ctl), "invalid type: Leaf")
}

func (s *testSuiteGrpc) Test_MetadataCmd() {
	s.MockAdmin.SetResponse(&pb.ServerMetadata{
		IssuerURLs: &pb.IssuerURLs{
			AiaURL: &pb.IssuerURLTemplates{
				Mode:    pb.IssuerURLMode_Restricted,
				Default: "http://localhost:8888/v1/cert/:ISSUER_ID",
				Allowed: []string{
					"http://localhost:8888/v1/cert/:ISSUER_ID",
					"http://pki.example.com/ca/:ISSUER_ID.crt",
				},
			},
			OcspURL: &pb.IssuerURLTemplates{
				Mode: pb.IssuerURLMode_Unconfigured,
			},
			CrlURL: &pb.IssuerURLTemplates{
				Mode:    pb.IssuerURLMode_Suggested,
				Default: "http://localhost:8888/v1/crl/:ISSUER_ID",
			},
		},
		OrgKeyProviders: &pb.OrgKeyProvidersMetadata{
			Enabled: true,
			Providers: []*pb.OrgKeyProviderOption{
				{
					Cloud:        pb.KeyProviderCloud_AWS,
					Manufacturer: "AWSKMS",
					Forms: []pb.KeyProviderCredentialForm_Enum{
						pb.KeyProviderCredentialForm_Role,
						pb.KeyProviderCredentialForm_AccessKey,
					},
				},
				{
					Cloud:        pb.KeyProviderCloud_GCP,
					Manufacturer: "GCPKMS",
					Forms: []pb.KeyProviderCredentialForm_Enum{
						pb.KeyProviderCredentialForm_ServiceAccountKey,
					},
				},
			},
		},
	})
	cmd := &admin.MetadataCmd{Org: "5"}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)
	s.True(proto.Equal(&privpb.GetServerMetadataRequest{OrgID: "5"}, s.LastRequest()))

	// the metadata is the same for every org: the operator names none
	s.Require().NoError((&admin.MetadataCmd{}).Run(s.Ctl))
	s.True(proto.Equal(&privpb.GetServerMetadataRequest{}, s.LastRequest()))
}

func (s *testSuiteGrpc) Test_SummaryCmd() {
	s.MockAdmin.SetResponse(ctlSummary())
	cmd := &admin.SummaryCmd{OrgScope: admin.OrgScope{Org: "5", Project: "201"}}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)
}

// ctlCeremony is a ceremony that waits for its second approval
func ctlCeremony() *pb.Ceremony {
	return &pb.Ceremony{
		ID:          "60",
		OrgID:       "5",
		Type:        pb.CeremonyType_IssuerKey,
		Status:      pb.CeremonyStatus_Pending,
		Label:       "root",
		Description: "the root of the org",
		Digest:      "9f2c4e6a8b0d1f3a5c7e9b1d3f5a7c9e0b2d4f6a8c0e1a3b5d7f9c1e3a5b7d9f",
		Required:    2,
		Approvals: []*pb.CeremonyApproval{
			{
				Principal: "user:42",
				Email:     "admin@example.com",
				Decision:  pb.ApprovalDecision_Approved,
				Digest:    "9f2c4e6a8b0d1f3a5c7e9b1d3f5a7c9e0b2d4f6a8c0e1a3b5d7f9c1e3a5b7d9f",
				CreatedAt: "2026-03-01T10:00:00Z",
			},
		},
		RequestedBy: "42",
		Requester:   "admin@example.com",
		Preview: &pb.CeremonyPreview{
			Subject:            "CN=Corp Root CA,O=Corp",
			Issuer:             "CN=Corp Root CA,O=Corp",
			NotBefore:          "2026-03-01T09:30:00Z",
			NotAfter:           "2046-03-01T10:00:00Z",
			KeyUsages:          []string{"cert sign", "crl sign"},
			IsCA:               true,
			PathLen:            -1,
			KeyAlgorithm:       "ECDSA 384",
			SignatureAlgorithm: "ECDSA-SHA384",
			IssuerLabel:        "root",
			Profile:            "root_ca",
			KeyProvider:        "root",
		},
		Request:   `{"OrgID":"5","Label":"root","Type":1,"Subject":{"CommonName":"Corp Root CA"},"Profile":"root_ca"}`,
		ExpiresAt: "2026-03-08T10:00:00Z",
		CreatedAt: "2026-03-01T10:00:00Z",
		UpdatedAt: "2026-03-01T10:00:00Z",
	}
}

// ctlExecutedCeremony is a ceremony that ran, with what it made
func ctlExecutedCeremony(typ pb.CeremonyType_Enum, refID string) *pb.Ceremony {
	c := ctlCeremony()
	c.Type = typ
	c.Status = pb.CeremonyStatus_Executed
	c.Approvals = append(c.Approvals, &pb.CeremonyApproval{
		Principal: "user:44",
		Email:     "security@example.com",
		Decision:  pb.ApprovalDecision_Approved,
		Comment:   "compared on a call",
		Digest:    c.Digest,
		CreatedAt: "2026-03-01T11:00:00Z",
	})
	c.RefID = refID
	c.ExecutedAt = "2026-03-01T12:00:00Z"
	c.ExecutedBy = "admin@example.com"
	c.UpdatedAt = c.ExecutedAt
	return c
}

func (s *testSuiteGrpc) Test_CeremonyListCmd() {
	failed := ctlCeremony()
	failed.ID = "61"
	failed.ProjectID = "7"
	failed.Status = pb.CeremonyStatus_Failed
	failed.Type = pb.CeremonyType_IssuerActivation
	s.MockAdmin.SetResponse(&pb.CeremoniesResponse{
		Ceremonies: []*pb.Ceremony{failed, ctlCeremony()},
		NextPage:   &pb.NextPage{Cursor: "next-cursor"},
	})
	cmd := &admin.CeremonyListCmd{
		OrgFilter: admin.OrgFilter{Org: "5", Project: "7"},
		Status:    "pending",
		Type:      "IssuerKey",
		PageFlags: cliflags.PageFlags{Limit: 10, Cursor: "c1"},
	}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)
	s.Require().NoError(cmd.Run(s.Ctl))
	s.True(proto.Equal(&privpb.ListCeremoniesRequest{
		OrgID:     "5",
		ProjectID: "7",
		Status:    pb.CeremonyStatus_Pending,
		Type:      pb.CeremonyType_IssuerKey,
		Limit:     10,
		Cursor:    "c1",
	}, s.LastRequest()), s.LastRequest())

	s.EqualError((&admin.CeremonyListCmd{Status: "Nope"}).Run(s.Ctl), "invalid status: Nope")
	s.EqualError((&admin.CeremonyListCmd{Type: "Nope"}).Run(s.Ctl), "invalid type: Nope")
}

func (s *testSuiteGrpc) Test_CeremonyDecisionCmds() {
	ref := admin.CeremonyRef{Org: "5", Project: "7", ID: "60"}

	// the record an approver reads: the preview, the approvals, the request
	s.MockAdmin.SetResponse(ctlCeremony())
	get := &admin.CeremonyGetCmd{CeremonyRef: ref}
	s.runPrinted(func() error { return get.Run(s.Ctl) }, &s.MockAdmin.Err)
	s.Require().NoError(get.Run(s.Ctl))
	s.True(proto.Equal(&privpb.GetCeremonyRequest{OrgID: "5", ProjectID: "7", ID: "60"}, s.LastRequest()), s.LastRequest())
	s.Contains(s.Out.String(), "1 of 2")
	s.Contains(s.Out.String(), ctlCeremony().Digest)

	approved := ctlCeremony()
	approved.Status = pb.CeremonyStatus_Approved
	approved.Approvals = ctlExecutedCeremony(pb.CeremonyType_IssuerKey, "").Approvals
	s.MockAdmin.SetResponse(approved)
	approve := &admin.CeremonyApproveCmd{CeremonyRef: ref, Digest: approved.Digest, Comment: "compared on a call"}
	s.runPrinted(func() error { return approve.Run(s.Ctl) }, &s.MockAdmin.Err)
	s.Require().NoError(approve.Run(s.Ctl))
	s.True(proto.Equal(&privpb.ApproveCeremonyRequest{
		OrgID:     "5",
		ProjectID: "7",
		ID:        "60",
		Digest:    approved.Digest,
		Comment:   "compared on a call",
	}, s.LastRequest()), s.LastRequest())

	rejected := ctlCeremony()
	rejected.Status = pb.CeremonyStatus_Rejected
	s.MockAdmin.SetResponse(rejected)
	reject := &admin.CeremonyRejectCmd{CeremonyRef: ref, Comment: "not the subject we agreed"}
	s.runPrinted(func() error { return reject.Run(s.Ctl) }, &s.MockAdmin.Err)
	s.Require().NoError(reject.Run(s.Ctl))
	s.True(proto.Equal(&privpb.RejectCeremonyRequest{
		OrgID:     "5",
		ProjectID: "7",
		ID:        "60",
		Comment:   "not the subject we agreed",
	}, s.LastRequest()), s.LastRequest())

	canceled := ctlCeremony()
	canceled.Status = pb.CeremonyStatus_Canceled
	s.MockAdmin.SetResponse(canceled)
	cancel := &admin.CeremonyCancelCmd{CeremonyRef: ref}
	s.runPrinted(func() error { return cancel.Run(s.Ctl) }, &s.MockAdmin.Err)
	s.Require().NoError(cancel.Run(s.Ctl))
	s.True(proto.Equal(&privpb.CancelCeremonyRequest{OrgID: "5", ProjectID: "7", ID: "60"}, s.LastRequest()), s.LastRequest())
}

func (s *testSuiteGrpc) Test_CeremonyExecuteCmd() {
	ref := admin.CeremonyRef{Org: "5", ID: "60"}

	// a ceremony that made an issuer
	s.MockAdmin.SetResponse(&pb.ExecuteCeremonyResponse{
		Ceremony: ctlExecutedCeremony(pb.CeremonyType_IssuerKey, "10"),
		Issuer:   ctlIssuer(),
	})
	cmd := &admin.CeremonyExecuteCmd{CeremonyRef: ref}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &s.MockAdmin.Err)
	s.Require().NoError(cmd.Run(s.Ctl))
	s.True(proto.Equal(&privpb.ExecuteCeremonyRequest{OrgID: "5", ID: "60"}, s.LastRequest()), s.LastRequest())

	// a ceremony that changed the policy
	s.MockAdmin.SetResponse(&pb.ExecuteCeremonyResponse{
		Ceremony: ctlExecutedCeremony(pb.CeremonyType_PolicyChange, "70"),
		Policy:   ctlPolicy(),
	})
	s.Out.Reset()
	s.Require().NoError(cmd.Run(s.Ctl))
	s.CapturePrint()

	// the files of a signing step: all three, and none that exists
	dir := s.T().TempDir()
	files := cliflags.SignedFiles{
		Certificate:   filepath.Join(dir, "issuing.pem"),
		Intermediates: filepath.Join(dir, "issuing.chain.pem"),
		Root:          filepath.Join(dir, "issuing.root.pem"),
	}
	partial := &admin.CeremonyExecuteCmd{CeremonyRef: ref, SignedFiles: cliflags.SignedFiles{Certificate: files.Certificate}}
	s.EqualError(partial.Run(s.Ctl), "the files of the signed certificate are required: --certificate, --intermediates and --root")
	exists := s.tempPEM("exists.pem")
	taken := &admin.CeremonyExecuteCmd{CeremonyRef: ref, SignedFiles: files}
	taken.Root = exists
	s.EqualError(taken.Run(s.Ctl), "file exists and is not replaced: "+exists)

	// a ceremony that signs nothing writes no file, and is not run
	sign := &admin.CeremonyExecuteCmd{CeremonyRef: ref, SignedFiles: files}
	s.MockAdmin.SetResponse(ctlCeremony())
	s.EqualError(sign.Run(s.Ctl), "ceremony 60 signs no certificate of a subordinate CA: it writes no file")
	s.IsType(&privpb.GetCeremonyRequest{}, s.LastRequest(), "the ceremony was not executed")

	// the signing step writes what the other tier activates its issuer with
	signing := ctlCeremony()
	signing.Type = pb.CeremonyType_IssuerCertificate
	signing.Status = pb.CeremonyStatus_Approved
	s.MockAdmin.SetResponses([]proto.Message{
		signing,
		&pb.ExecuteCeremonyResponse{
			Ceremony: ctlExecutedCeremony(pb.CeremonyType_IssuerCertificate, "30"),
			IssuerCertificate: &pb.IssuerCertificateResponse{
				Certificate:   ctlCertificate(),
				Intermediates: testPEM,
				Root:          testRootPEM,
				RequestSha256: "5e9d11a0",
			},
		},
	})
	s.Out.Reset()
	s.Require().NoError(sign.Run(s.Ctl))
	s.CapturePrint()
	for path, exp := range map[string]string{
		files.Certificate:   testPEM,
		files.Intermediates: testPEM,
		files.Root:          testRootPEM,
	} {
		written, err := os.ReadFile(path)
		s.Require().NoError(err)
		s.Equal(exp, string(written), path)
	}

	// an answer without the certificate writes nothing
	dir = s.T().TempDir()
	empty := &admin.CeremonyExecuteCmd{
		CeremonyRef: ref,
		SignedFiles: cliflags.SignedFiles{
			Certificate:   filepath.Join(dir, "issuing.pem"),
			Intermediates: filepath.Join(dir, "issuing.chain.pem"),
			Root:          filepath.Join(dir, "issuing.root.pem"),
		},
	}
	s.MockAdmin.SetResponses([]proto.Message{
		signing,
		&pb.ExecuteCeremonyResponse{Ceremony: ctlExecutedCeremony(pb.CeremonyType_IssuerCertificate, "30")},
	})
	s.EqualError(empty.Run(s.Ctl), "the answer has no certificate")
	_, err := os.Stat(empty.Certificate)
	s.ErrorIs(err, os.ErrNotExist)
}

func ctlPolicy() *pb.ApprovalPolicy {
	return &pb.ApprovalPolicy{
		OrgID:       "5",
		Approvals:   2,
		CeremonyTTL: "168h0m0s",
		UpdatedAt:   "2026-03-01T00:00:00Z",
	}
}

func (s *testSuiteGrpc) Test_PolicyCmds() {
	s.MockAdmin.SetResponse(ctlPolicy())
	get := &admin.PolicyGetCmd{OrgScope: admin.OrgScope{Org: "5", Project: "7"}}
	s.runPrinted(func() error { return get.Run(s.Ctl) }, &s.MockAdmin.Err)
	s.Require().NoError(get.Run(s.Ctl))
	s.True(proto.Equal(&privpb.GetPolicyRequest{OrgID: "5", ProjectID: "7"}, s.LastRequest()), s.LastRequest())

	// the policy of a project
	project := ctlPolicy()
	project.ProjectID = "7"
	project.Approvals = 3
	s.MockAdmin.SetResponse(project)
	set := &admin.PolicySetCmd{OrgScope: admin.OrgScope{Org: "5", Project: "7"}, Approvals: 3, TTL: "48h"}
	s.runPrinted(func() error { return set.Run(s.Ctl) }, &s.MockAdmin.Err)
	s.Require().NoError(set.Run(s.Ctl))
	want := &privpb.SetPolicyRequest{OrgID: "5", ProjectID: "7", Approvals: 3, CeremonyTTL: "48h"}
	s.True(proto.Equal(want, s.LastRequest()), s.LastRequest())

	s.EqualError((&admin.PolicySetCmd{OrgScope: admin.OrgScope{Org: "5"}}).Run(s.Ctl), "approvals is required: at least 1")

	// under a policy of two approvals the change is a ceremony
	change := ctlCeremony()
	change.Type = pb.CeremonyType_PolicyChange
	change.Label = "approval policy"
	change.Preview = &pb.CeremonyPreview{}
	change.Request = `{"OrgID":"5","ProjectID":"7","Approvals":3,"CeremonyTTL":"48h"}`
	s.MockAdmin.SetResponse(change)
	set.CeremonyFlags = admin.CeremonyFlags{Ceremony: true, Description: "three people for the root project"}
	s.Out.Reset()
	s.Require().NoError(set.Run(s.Ctl))
	s.CapturePrint()
	s.True(proto.Equal(&privpb.CreateCeremonyRequest{
		OrgID:        "5",
		ProjectID:    "7",
		Description:  "three people for the root project",
		PolicyChange: want,
	}, s.LastRequest()), s.LastRequest())
}

// Test_IssuerCeremonyFlags covers --ceremony of the commands of the
// operations on an authority: the request the command would run is the
// operation of a ceremony, and nothing runs
func (s *testSuiteGrpc) Test_IssuerCeremonyFlags() {
	s.MockAdmin.SetResponse(ctlCeremony())
	flags := admin.CeremonyFlags{Ceremony: true, Description: "why"}
	created := func() *privpb.CreateCeremonyRequest {
		s.T().Helper()
		req, ok := s.LastRequest().(*privpb.CreateCeremonyRequest)
		s.Require().True(ok, "%T", s.LastRequest())
		s.Equal("5", req.OrgID)
		s.Equal("why", req.Description)
		return req
	}

	register := &admin.IssuerRegisterCmd{
		OrgScope:      admin.OrgScope{Org: "5", Project: "7"},
		Label:         "root",
		Type:          "Root",
		SubjectFlags:  cliflags.SubjectFlags{CN: "Corp Root CA"},
		KeyFlags:      cliflags.KeyFlags{KeyAlgo: "ECDSA", KeySize: 384, KeyProvider: "root"},
		Profile:       "root_ca",
		Replace:       "101",
		CeremonyFlags: flags,
	}
	s.Require().NoError(register.Run(s.Ctl))
	s.CapturePrint()
	req := created()
	s.Equal("7", req.ProjectID)
	s.True(proto.Equal(&privpb.RegisterIssuerRequest{
		OrgID:       "5",
		ProjectID:   "7",
		Label:       "root",
		Type:        pb.AuthorityType_Root,
		Subject:     &pb.X509Subject{CommonName: "Corp Root CA"},
		KeySpec:     &pb.KeySpec{Algo: "ECDSA", Size: 384},
		KeyProvider: "root",
		Profile:     "root_ca",
		ReplaceID:   "101",
	}, req.IssuerKey), req.IssuerKey)
	s.Nil(req.IssuerImport)

	// an import by the URI of its key; a key file is not stored in a
	// ceremony
	cert := s.tempPEM("issuer.pem")
	imported := &admin.IssuerImportCmd{
		OrgScope:      admin.OrgScope{Org: "5"},
		Label:         "imported",
		Type:          "Issuing",
		Certificate:   cert,
		KeyURI:        "pkcs11:id=1",
		Replace:       "101",
		CeremonyFlags: flags,
	}
	s.Require().NoError(imported.Run(s.Ctl))
	req = created()
	s.Require().NotNil(req.IssuerImport)
	s.Equal("pkcs11:id=1", req.IssuerImport.KeyURI)
	s.Equal("101", req.IssuerImport.ReplaceID)
	s.Equal(strings.TrimSpace(testPEM), req.IssuerImport.Certificate)
	imported.KeyURI = ""
	imported.KeyFile = s.tempPEM("issuer.key")
	s.EqualError(imported.Run(s.Ctl), "a ceremony takes no private key: import the key by --key-uri")

	// a signing step: nothing is signed, so no file is named
	request := filepath.Join(s.T().TempDir(), "issuing.csr")
	s.Require().NoError(os.WriteFile(request, []byte(testCSR), 0600))
	sign := &admin.IssuerSignCmd{
		Org:           "5",
		Issuer:        "10",
		Profile:       "issuing_ca",
		Request:       request,
		Sha256:        "5E:9D:11:A0",
		CeremonyFlags: flags,
	}
	s.Require().NoError(sign.Run(s.Ctl))
	req = created()
	s.True(proto.Equal(&privpb.SignIssuerCertificateRequest{
		OrgID:         "5",
		IssuerID:      "10",
		Profile:       "issuing_ca",
		Request:       strings.TrimSpace(testCSR),
		RequestSha256: "5E:9D:11:A0",
	}, req.IssuerCertificate), req.IssuerCertificate)
	sign.Certificate = filepath.Join(s.T().TempDir(), "issuing.pem")
	s.EqualError(sign.Run(s.Ctl), "a ceremony signs nothing yet: name the files with 'ca ceremony execute'")
	// without --ceremony the files are required
	sign.CeremonyFlags = admin.CeremonyFlags{}
	s.EqualError(sign.Run(s.Ctl), "the files of the signed certificate are required: --certificate, --intermediates and --root")

	activate := &admin.IssuerActivateCmd{
		Org:           "5",
		Project:       "7",
		ID:            "11",
		Certificate:   s.tempPEM("signed.pem"),
		Root:          s.tempPEM("root.pem"),
		Replace:       "101",
		CeremonyFlags: flags,
	}
	s.Require().NoError(activate.Run(s.Ctl))
	req = created()
	s.True(proto.Equal(&privpb.ActivateIssuerRequest{
		OrgID:       "5",
		ProjectID:   "7",
		ID:          "11",
		Certificate: strings.TrimSpace(testPEM),
		Root:        strings.TrimSpace(testPEM),
		ReplaceID:   "101",
	}, req.IssuerActivation), req.IssuerActivation)

	destroy := &admin.IssuerDestroyCmd{Org: "5", ID: "10", CeremonyFlags: flags}
	s.Require().NoError(destroy.Run(s.Ctl))
	req = created()
	s.True(proto.Equal(&privpb.UpdateIssuerRequest{
		OrgID:  "5",
		ID:     "10",
		Status: pb.IssuerStatus_Destroyed,
	}, req.IssuerDestruction), req.IssuerDestruction)
	destroy.LeaveKey = true
	s.Require().NoError(destroy.Run(s.Ctl))
	s.True(created().IssuerDestruction.LeaveKey)

	s.MockAdmin.Err = errors.New("something happened")
	defer func() { s.MockAdmin.Err = nil }()
	s.EqualError(destroy.Run(s.Ctl), "unexpected: something happened")
}
