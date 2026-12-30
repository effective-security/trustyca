package ca_test

import (
	"os"
	"path/filepath"

	"github.com/effective-security/trustyca/api/cli/command/ca"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/cliflags"
	"google.golang.org/protobuf/types/known/emptypb"
)

func (s *testSuiteGrpc) Test_IssuerListCmd() {
	s.MockCA.SetResponse(&pb.IssuersResponse{
		Issuers:  []*pb.Issuer{testIssuer(), testPendingIssuer()},
		NextPage: &pb.NextPage{Cursor: "next-cursor"},
	})
	cmd := &ca.IssuerListCmd{
		Scope:     ca.Scope{Project: "7"},
		Status:    "Active",
		Type:      "Issuing",
		IDs:       []string{"10"},
		IKIDs:     []string{"0a1b2c"},
		PageFlags: cliflags.PageFlags{Limit: 10, Cursor: "c1"},
	}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &pb.ListIssuersRequest{
		ProjectID: "7",
		Status:    pb.IssuerStatus_Active,
		Type:      pb.AuthorityType_Issuing,
		IDs:       []string{"10"},
		IKIDs:     []string{"0a1b2c"},
		Limit:     10,
		Cursor:    "c1",
	})

	s.EqualError((&ca.IssuerListCmd{Status: "Nope"}).Run(s.Ctl), "invalid status: Nope")
	s.EqualError((&ca.IssuerListCmd{Type: "Nope"}).Run(s.Ctl), "invalid type: Nope")
}

func (s *testSuiteGrpc) Test_IssuerGetCmd() {
	s.MockCA.SetResponse(testIssuer())
	cmd := &ca.IssuerGetCmd{Scope: ca.Scope{Project: "7"}, Label: "issuing"}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &pb.GetIssuerRequest{
		ProjectID: "7",
		Label:     "issuing",
	})
	s.EqualError((&ca.IssuerGetCmd{}).Run(s.Ctl), "issuer ID, label or key identifier is required")
}

func (s *testSuiteGrpc) Test_IssuerRegisterCmd() {
	s.MockCA.SetResponse(testIssuer())
	cmd := &ca.IssuerRegisterCmd{
		Scope:        ca.Scope{Project: "7"},
		Label:        "issuing",
		Type:         "Issuing",
		SubjectFlags: cliflags.SubjectFlags{CN: "Corp Issuing CA", Organization: "Corp", Country: "US"},
		SAN:          []string{"ca.example.com"},
		KeyFlags:     cliflags.KeyFlags{KeyAlgo: "ECDSA", KeySize: 384, KeyProvider: "issuing"},
		Parent:       "1",
		Profile:      "issuing_ca",
		Replace:      "101",
		IssuerSettings: cliflags.IssuerSettings{
			CrlURL:          "http://localhost:8888/v1/crl/:ISSUER_ID",
			AllowedProfiles: []string{"ocsp"},
		},
	}
	want := &pb.RegisterIssuerRequest{
		ProjectID: "7",
		Label:     "issuing",
		Type:      pb.AuthorityType_Issuing,
		Subject: &pb.X509Subject{
			CommonName: "Corp Issuing CA",
			Names: []*pb.X509Name{{
				Country:      "US",
				Organisation: "Corp",
			}},
		},
		KeySpec:     &pb.KeySpec{Algo: "ECDSA", Size: 384},
		KeyProvider: "issuing",
		ParentID:    "1",
		Profile:     "issuing_ca",
		Config: &pb.IssuerConfig{
			CrlURL:          "http://localhost:8888/v1/crl/:ISSUER_ID",
			AllowedProfiles: []string{"ocsp"},
		},
		SAN:       []string{"ca.example.com"},
		ReplaceID: "101",
	}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, want)

	// with --ceremony the request is frozen for its approvals
	s.MockCA.SetResponse(testCeremony())
	cmd.Ceremony = true
	cmd.Description = "the issuing CA of the project"
	s.Require().NoError(cmd.Run(s.Ctl))
	s.sent(&pb.CreateCeremonyRequest{
		ProjectID:   "7",
		Description: "the issuing CA of the project",
		IssuerKey:   want,
	})

	s.EqualError((&ca.IssuerRegisterCmd{Label: "x"}).Run(s.Ctl), "type is required")
	s.EqualError((&ca.IssuerRegisterCmd{Label: "x", Type: "Nope"}).Run(s.Ctl), "invalid type: Nope")
	s.EqualError((&ca.IssuerRegisterCmd{Label: "x", Type: "Root"}).Run(s.Ctl), "subject is required: --cn")
}

func (s *testSuiteGrpc) Test_IssuerImportCmd() {
	cert := s.tempFile("issuing.pem", testPEM)
	root := s.tempFile("root.pem", testRootPEM)
	key := s.tempFile("issuing.key", "-----BEGIN PRIVATE KEY-----\nMIIBkey\n-----END PRIVATE KEY-----\n")
	s.MockCA.SetResponse(testIssuer())
	cmd := &ca.IssuerImportCmd{
		Scope:       ca.Scope{Project: "7"},
		Label:       "issuing",
		Type:        "Issuing",
		Certificate: cert,
		Root:        root,
		KeyURI:      "pkcs11:token=ca;object=trustyca/5/7/issuing",
		Replace:     "101",
	}
	want := &pb.ImportIssuerRequest{
		ProjectID:   "7",
		Label:       "issuing",
		Type:        pb.AuthorityType_Issuing,
		Certificate: "-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----",
		Root:        "-----BEGIN CERTIFICATE-----\nMIIBroot\n-----END CERTIFICATE-----",
		KeyURI:      "pkcs11:token=ca;object=trustyca/5/7/issuing",
		ReplaceID:   "101",
	}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, want)

	s.MockCA.SetResponse(testCeremony())
	cmd.Ceremony = true
	s.Require().NoError(cmd.Run(s.Ctl))
	s.sent(&pb.CreateCeremonyRequest{ProjectID: "7", IssuerImport: want})

	cmd.KeyFile = key
	s.EqualError(cmd.Run(s.Ctl), "one of --key-uri and --key-file is required")
	cmd.KeyURI = ""
	s.EqualError(cmd.Run(s.Ctl), "a ceremony takes no private key: import the key by --key-uri")
	cmd.Ceremony = false
	cmd.Certificate = filepath.Join(s.T().TempDir(), "missing.pem")
	s.ErrorContains(cmd.Run(s.Ctl), "unable to read the certificate")
	s.EqualError((&ca.IssuerImportCmd{Label: "x"}).Run(s.Ctl), "type is required")
}

func (s *testSuiteGrpc) Test_IssuerRequestCmd() {
	out := filepath.Join(s.T().TempDir(), "l2.csr")
	s.MockCA.SetResponse(testPendingIssuer())
	cmd := &ca.IssuerRequestCmd{Scope: ca.Scope{Project: "7"}, ID: "12", Out: out}
	s.Require().NoError(cmd.Run(s.Ctl))
	s.CapturePrint()
	s.sent(&pb.GetIssuerRequest{ProjectID: "7", ID: "12"})
	written, err := os.ReadFile(out)
	s.Require().NoError(err)
	s.Equal(testCSR, string(written))

	// a request file is not replaced
	s.EqualError(cmd.Run(s.Ctl), "file exists and is not replaced: "+out)

	// an active issuer has no request, and writes no file
	s.MockCA.SetResponse(testIssuer())
	cmd.Out = filepath.Join(s.T().TempDir(), "active.csr")
	s.EqualError(cmd.Run(s.Ctl), "issuer 10 is not pending: it has no certificate request")
	s.NoFileExists(cmd.Out)

	// the issuer of another project is refused
	other := testPendingIssuer()
	other.ProjectID = "8"
	s.MockCA.SetResponse(other)
	s.EqualError(cmd.Run(s.Ctl), "issuer 12 is not of the project 7")
	s.NoFileExists(cmd.Out)
}

func (s *testSuiteGrpc) Test_IssuerSignCmd() {
	csr := s.tempFile("l2.csr", testCSR)
	dir := s.T().TempDir()
	signed := testCertificate()
	signed.Subject = "CN=Corp L2 CA"
	s.MockCA.SetResponse(&pb.IssuerCertificateResponse{
		Certificate:   signed,
		Intermediates: "l1 certificate",
		Root:          testRootPEM,
		RequestSha256: "5e6f",
	})
	cmd := &ca.IssuerSignCmd{
		Scope:    ca.Scope{Project: "8"},
		Issuer:   "11",
		Profile:  "issuing_ca",
		Request:  csr,
		Sha256:   "5e6f",
		NotAfter: "2030-01-01T00:00:00Z",
		Label:    "Corp L2 CA",
		SignedFiles: cliflags.SignedFiles{
			Certificate:   filepath.Join(dir, "l2.pem"),
			Intermediates: filepath.Join(dir, "l2.chain.pem"),
			Root:          filepath.Join(dir, "l2.root.pem"),
		},
	}
	want := &pb.SignIssuerCertificateRequest{
		ProjectID:     "8",
		IssuerID:      "11",
		Profile:       "issuing_ca",
		Request:       "-----BEGIN CERTIFICATE REQUEST-----\nMIIBrequest\n-----END CERTIFICATE REQUEST-----",
		RequestSha256: "5e6f",
		NotAfter:      "2030-01-01T00:00:00Z",
		Label:         "Corp L2 CA",
	}
	s.Require().NoError(cmd.Run(s.Ctl))
	s.CapturePrint()
	s.sent(want)
	for file, content := range map[string]string{
		cmd.Certificate:   testPEM,
		cmd.Intermediates: "l1 certificate\n",
		cmd.Root:          testRootPEM,
	} {
		written, err := os.ReadFile(file)
		s.Require().NoError(err)
		s.Equal(content, string(written), file)
	}

	// the files are named, and none exists, before anything is signed
	before := s.LastRequest()
	s.EqualError(cmd.Run(s.Ctl), "file exists and is not replaced: "+cmd.Certificate)
	partial := &ca.IssuerSignCmd{Request: csr, SignedFiles: cliflags.SignedFiles{Certificate: filepath.Join(dir, "x.pem")}}
	s.EqualError(partial.Run(s.Ctl), "the files of the signed certificate are required: --certificate, --intermediates and --root")
	s.Same(before, s.LastRequest(), "no call was made")

	// a ceremony signs nothing yet, and takes no file
	s.EqualError((&ca.IssuerSignCmd{Request: csr, SignedFiles: cmd.SignedFiles, CeremonyFlags: ca.CeremonyFlags{Ceremony: true}}).Run(s.Ctl),
		"a ceremony signs nothing yet: name the files with 'ca ceremony execute'")
	s.MockCA.SetResponse(testCeremony())
	cmd.SignedFiles = cliflags.SignedFiles{}
	cmd.Ceremony = true
	s.Require().NoError(cmd.Run(s.Ctl))
	s.sent(&pb.CreateCeremonyRequest{ProjectID: "8", IssuerCertificate: want})
}

func (s *testSuiteGrpc) Test_IssuerActivateCmd() {
	cert := s.tempFile("l2.pem", testPEM)
	chain := s.tempFile("l2.chain.pem", "l1 certificate")
	root := s.tempFile("l2.root.pem", testRootPEM)
	s.MockCA.SetResponse(testIssuer())
	cmd := &ca.IssuerActivateCmd{
		Scope:         ca.Scope{Project: "7"},
		ID:            "12",
		Certificate:   cert,
		Intermediates: chain,
		Root:          root,
		Replace:       "101",
	}
	want := &pb.ActivateIssuerRequest{
		ProjectID:     "7",
		ID:            "12",
		Certificate:   "-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----",
		Intermediates: "l1 certificate",
		Root:          "-----BEGIN CERTIFICATE-----\nMIIBroot\n-----END CERTIFICATE-----",
		ReplaceID:     "101",
	}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, want)

	s.MockCA.SetResponse(testCeremony())
	cmd.Ceremony = true
	s.Require().NoError(cmd.Run(s.Ctl))
	s.sent(&pb.CreateCeremonyRequest{ProjectID: "7", IssuerActivation: want})

	// the digest is compared with a certificate that parses
	cmd.Sha256 = "00ff"
	s.ErrorContains(cmd.Run(s.Ctl), "unable to parse the certificate")
}

func (s *testSuiteGrpc) Test_IssuerLifecycleCmds() {
	s.MockCA.SetResponse(&emptypb.Empty{})
	s.Require().NoError((&ca.IssuerDeleteCmd{Scope: ca.Scope{Project: "7"}, ID: "12"}).Run(s.Ctl))
	s.sent(&pb.DeleteIssuerRequest{ProjectID: "7", ID: "12"})

	archived := testIssuer()
	archived.Status = pb.IssuerStatus_Archived
	s.MockCA.SetResponse(archived)
	s.Require().NoError((&ca.IssuerArchiveCmd{Scope: ca.Scope{Project: "7"}, ID: "10"}).Run(s.Ctl))
	s.CapturePrint()
	s.sent(&pb.UpdateIssuerRequest{ProjectID: "7", ID: "10", Status: pb.IssuerStatus_Archived})

	destroy := &ca.IssuerDestroyCmd{Scope: ca.Scope{Project: "7"}, ID: "10"}
	s.Require().NoError(destroy.Run(s.Ctl))
	s.sent(&pb.UpdateIssuerRequest{ProjectID: "7", ID: "10", Status: pb.IssuerStatus_Destroyed})

	s.MockCA.SetResponse(testCeremony())
	destroy.Ceremony = true
	s.Require().NoError(destroy.Run(s.Ctl))
	s.sent(&pb.CreateCeremonyRequest{
		ProjectID:         "7",
		IssuerDestruction: &pb.UpdateIssuerRequest{ProjectID: "7", ID: "10", Status: pb.IssuerStatus_Destroyed},
	})
	destroy.LeaveKey = true
	s.Require().NoError(destroy.Run(s.Ctl))
	left := &pb.UpdateIssuerRequest{ProjectID: "7", ID: "10", Status: pb.IssuerStatus_Destroyed, LeaveKey: true}
	s.sent(&pb.CreateCeremonyRequest{ProjectID: "7", IssuerDestruction: left})

	s.MockCA.SetResponse(archived)
	destroy.Ceremony = false
	s.Require().NoError(destroy.Run(s.Ctl))
	s.sent(left)
}
