package ca_test

import (
	"encoding/pem"
	"os"
	"path/filepath"

	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/cli/command"
	"github.com/effective-security/trustyca/api/cli/command/ca"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/cliflags"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/types/known/emptypb"
)

const templatesDir = "../../../../etc/dev/profiles"

func (s *testSuiteGrpc) Test_CeremonyCmds() {
	s.MockCA.SetResponse(&pb.CeremoniesResponse{Ceremonies: []*pb.Ceremony{testCeremony()}})
	list := &ca.CeremonyListCmd{
		Scope:     ca.Scope{Project: "7"},
		Status:    "pending",
		Type:      "IssuerKey",
		PageFlags: cliflags.PageFlags{Limit: 10},
	}
	s.runPrinted(func() error { return list.Run(s.Ctl) }, &pb.ListCeremoniesRequest{
		ProjectID: "7",
		Status:    pb.CeremonyStatus_Pending,
		Type:      pb.CeremonyType_IssuerKey,
		Limit:     10,
	})
	s.EqualError((&ca.CeremonyListCmd{Status: "Nope"}).Run(s.Ctl), "invalid status: Nope")
	s.EqualError((&ca.CeremonyListCmd{Type: "Nope"}).Run(s.Ctl), "invalid type: Nope")

	ref := ca.CeremonyRef{Scope: ca.Scope{Project: "7"}, ID: "60"}
	s.MockCA.SetResponse(testCeremony())
	s.runPrinted(func() error { return (&ca.CeremonyGetCmd{CeremonyRef: ref}).Run(s.Ctl) },
		&pb.GetCeremonyRequest{ProjectID: "7", ID: "60"})

	s.Require().NoError((&ca.CeremonyApproveCmd{CeremonyRef: ref, Digest: "9f2c4e6a", Comment: "compared"}).Run(s.Ctl))
	s.sent(&pb.ApproveCeremonyRequest{ProjectID: "7", ID: "60", Digest: "9f2c4e6a", Comment: "compared"})
	s.Require().NoError((&ca.CeremonyRejectCmd{CeremonyRef: ref, Comment: "wrong subject"}).Run(s.Ctl))
	s.sent(&pb.RejectCeremonyRequest{ProjectID: "7", ID: "60", Comment: "wrong subject"})
	s.Require().NoError((&ca.CeremonyCancelCmd{CeremonyRef: ref}).Run(s.Ctl))
	s.sent(&pb.CancelCeremonyRequest{ProjectID: "7", ID: "60"})
}

func (s *testSuiteGrpc) Test_CeremonyExecuteCmd() {
	ref := ca.CeremonyRef{Scope: ca.Scope{Project: "7"}, ID: "60"}
	executed := testCeremony()
	executed.Status = pb.CeremonyStatus_Executed
	s.MockCA.SetResponse(&pb.ExecuteCeremonyResponse{Ceremony: executed, Issuer: testIssuer()})
	s.Require().NoError((&ca.CeremonyExecuteCmd{CeremonyRef: ref}).Run(s.Ctl))
	s.CapturePrint()
	s.sent(&pb.ExecuteCeremonyRequest{ProjectID: "7", ID: "60"})

	// a ceremony that signs no certificate writes no file, and does not run
	dir := s.T().TempDir()
	files := cliflags.SignedFiles{
		Certificate:   filepath.Join(dir, "l2.pem"),
		Intermediates: filepath.Join(dir, "l2.chain.pem"),
		Root:          filepath.Join(dir, "l2.root.pem"),
	}
	s.MockCA.SetResponse(testCeremony())
	s.EqualError((&ca.CeremonyExecuteCmd{CeremonyRef: ref, SignedFiles: files}).Run(s.Ctl),
		"ceremony 60 signs no certificate of a subordinate CA: it writes no file")
	s.sent(&pb.GetCeremonyRequest{ProjectID: "7", ID: "60"})
	s.NoFileExists(files.Certificate)

	// the signing step writes the files of the other tier
	signing := testCeremony()
	signing.Type = pb.CeremonyType_IssuerCertificate
	s.MockCA.SetResponses(nil)
	s.MockCA.Resps = append(s.MockCA.Resps, signing, &pb.ExecuteCeremonyResponse{
		Ceremony: signing,
		IssuerCertificate: &pb.IssuerCertificateResponse{
			Certificate:   testCertificate(),
			Intermediates: "l1 certificate",
			Root:          testRootPEM,
		},
	})
	s.Require().NoError((&ca.CeremonyExecuteCmd{CeremonyRef: ref, SignedFiles: files}).Run(s.Ctl))
	s.sent(&pb.ExecuteCeremonyRequest{ProjectID: "7", ID: "60"})
	written, err := os.ReadFile(files.Root)
	s.Require().NoError(err)
	s.Equal(testRootPEM, string(written))
}

func (s *testSuiteGrpc) Test_PolicyCmds() {
	policy := &pb.ApprovalPolicy{
		OrgID:       "5",
		ProjectID:   "7",
		Approvals:   2,
		CeremonyTTL: "168h0m0s",
		UpdatedAt:   "2026-03-01T00:00:00Z",
	}
	s.MockCA.SetResponse(policy)
	s.runPrinted(func() error { return (&ca.PolicyGetCmd{Scope: ca.Scope{Project: "7"}}).Run(s.Ctl) },
		&pb.GetPolicyRequest{ProjectID: "7"})

	set := &ca.PolicySetCmd{Scope: ca.Scope{Project: "7"}, Approvals: 2, TTL: "168h"}
	want := &pb.SetPolicyRequest{ProjectID: "7", Approvals: 2, CeremonyTTL: "168h"}
	s.Require().NoError(set.Run(s.Ctl))
	s.sent(want)

	s.MockCA.SetResponse(testCeremony())
	set.Ceremony = true
	s.Require().NoError(set.Run(s.Ctl))
	s.sent(&pb.CreateCeremonyRequest{ProjectID: "7", PolicyChange: want})

	s.EqualError((&ca.PolicySetCmd{}).Run(s.Ctl), "approvals is required: at least 1")
}

func (s *testSuiteGrpc) Test_ProfileCmds() {
	s.MockCA.SetResponse(&pb.ProfileTemplatesResponse{Templates: []*pb.CertProfile{testProfile()}})
	s.runPrinted(func() error { return (&ca.ProfileTemplatesCmd{}).Run(s.Ctl) }, &pb.GetProfileTemplatesRequest{})

	s.MockCA.SetResponse(&pb.ProfilesResponse{Profiles: []*pb.CertProfile{testProfile()}})
	list := &ca.ProfileListCmd{
		Scope:     ca.Scope{Project: "7"},
		Issuer:    "issuing",
		IDs:       []string{"20"},
		Labels:    []string{"server"},
		PageFlags: cliflags.PageFlags{Limit: 5},
	}
	s.runPrinted(func() error { return list.Run(s.Ctl) }, &pb.ListProfilesRequest{
		ProjectID:   "7",
		IssuerLabel: "issuing",
		IDs:         []string{"20"},
		Labels:      []string{"server"},
		Limit:       5,
	})

	s.MockCA.SetResponse(testProfile())
	s.Require().NoError((&ca.ProfileGetCmd{Scope: ca.Scope{Project: "7"}, Label: "server"}).Run(s.Ctl))
	s.sent(&pb.GetProfileRequest{ProjectID: "7", Label: "server"})
	s.EqualError((&ca.ProfileGetCmd{}).Run(s.Ctl), "profile ID or label is required")

	// the copy of a template of the catalog: the flags are what differs
	register := &ca.ProfileRegisterCmd{
		Scope: ca.Scope{Project: "7"},
		ProfileSource: cliflags.ProfileSource{
			Template: "server",
			Label:    "web",
			Issuer:   "l2",
			Expiry:   "720h",
		},
	}
	s.Require().NoError(register.Run(s.Ctl))
	s.sent(&pb.RegisterProfileRequest{
		ProjectID: "7",
		Template:  "server",
		Profile: &pb.CertProfile{
			Label:       "web",
			IssuerLabel: "l2",
			Expiry:      "720h",
		},
	})

	// a file is read and checked before it is sent
	fromFile := &ca.ProfileRegisterCmd{ProfileSource: cliflags.ProfileSource{File: filepath.Join(templatesDir, "ocsp.yaml")}}
	s.Require().NoError(fromFile.Run(s.Ctl))
	s.Equal("ocsp", s.LastRequest().(*pb.RegisterProfileRequest).Profile.Label)
	fromFile.Expiry = "1h"
	s.EqualError(fromFile.Run(s.Ctl), "--description and --expiry change the copy of a template: edit the file instead")
	s.EqualError((&ca.ProfileRegisterCmd{}).Run(s.Ctl), "the profile file or the template is required: --file or --template")

	s.MockCA.SetResponse(&emptypb.Empty{})
	s.Require().NoError((&ca.ProfileDeleteCmd{Scope: ca.Scope{Project: "7"}, ID: "20"}).Run(s.Ctl))
	s.sent(&pb.DeleteProfileRequest{ProjectID: "7", ID: "20"})
}

func (s *testSuiteGrpc) Test_KeyProvidersCmd() {
	s.MockCA.SetResponse(&pb.KeyProvidersResponse{Providers: []*pb.KeyProvider{{
		Name:           "root",
		Description:    "KMS of the root and intermediate authorities",
		Kind:           pb.KeyProviderKind_KMS,
		Manufacturer:   "AWSKMS",
		AuthorityTypes: []pb.AuthorityType_Enum{pb.AuthorityType_Root, pb.AuthorityType_Intermediate},
	}}})
	cmd := &ca.KeyProvidersCmd{Scope: ca.Scope{Project: "7"}, Type: "Root"}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &pb.GetKeyProvidersRequest{
		ProjectID: "7",
		Type:      pb.AuthorityType_Root,
	})
	s.EqualError((&ca.KeyProvidersCmd{Type: "Nope"}).Run(s.Ctl), "invalid type: Nope")
}

func (s *testSuiteGrpc) Test_MetadataCmd() {
	s.MockCA.SetResponse(&pb.ServerMetadata{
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
		// key providers of orgs with access keys only
		OrgKeyProviders: &pb.OrgKeyProvidersMetadata{
			Enabled: true,
			Providers: []*pb.OrgKeyProviderOption{
				{
					Cloud:        pb.KeyProviderCloud_AWS,
					Manufacturer: "AWSKMS",
					Forms: []pb.KeyProviderCredentialForm_Enum{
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
	s.runPrinted(func() error { return (&ca.MetadataCmd{}).Run(s.Ctl) }, &pb.GetServerMetadataRequest{})
}

func (s *testSuiteGrpc) Test_SummaryCmd() {
	s.MockCA.SetResponse(&pb.SummaryResponse{
		At: "2026-03-01T00:00:00Z",
		Issuers: []*pb.IssuerStatusCount{
			{Status: pb.IssuerStatus_Active, Count: 3},
		},
		Certificates: []*pb.CertificateStatusCount{
			{Status: pb.CertificateStatus_Active, Count: 120},
		},
	})
	s.runPrinted(func() error { return (&ca.SummaryCmd{Scope: ca.Scope{Project: "7"}}).Run(s.Ctl) },
		&pb.GetSummaryRequest{ProjectID: "7"})
}

func (s *testSuiteGrpc) Test_RootRegisterCmd() {
	s.MockCA.SetResponse(&pb.RootCertificate{
		ID:        "50",
		OrgID:     "5",
		SKID:      "r00t",
		NotBefore: "2026-01-01T00:00:00Z",
		NotAfter:  "2046-01-01T00:00:00Z",
		Subject:   "CN=Corp Root CA",
		Sha256:    "beef",
		Trust:     pb.Trust_Private,
		Pem:       testRootPEM,
		CreatedAt: "2026-01-01T00:00:00Z",
	})
	cmd := &ca.RootRegisterCmd{Certificate: s.tempFile("root.pem", testRootPEM), Trust: "Private"}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &pb.RegisterRootRequest{
		Pem:   "-----BEGIN CERTIFICATE-----\nMIIBroot\n-----END CERTIFICATE-----",
		Trust: pb.Trust_Private,
	})
	s.EqualError((&ca.RootRegisterCmd{Trust: "Nope"}).Run(s.Ctl), "invalid trust: Nope")
}

func (s *testSuiteGrpc) Test_CertListCmd() {
	s.MockCA.SetResponse(&pb.CertificatesResponse{Certificates: []*pb.Certificate{testCertificate()}})
	cmd := &ca.CertListCmd{
		Scope:          ca.Scope{Project: "7"},
		IKID:           "0a1b2c",
		Profile:        "server",
		Status:         "Active",
		ExpiringBefore: "2026-05-01T00:00:00Z",
		PageFlags:      cliflags.PageFlags{Limit: 20},
	}
	s.runPrinted(func() error { return cmd.Run(s.Ctl) }, &pb.ListCertificatesRequest{
		ProjectID:      "7",
		IKID:           "0a1b2c",
		Profile:        "server",
		Status:         pb.CertificateStatus_Active,
		ExpiringBefore: "2026-05-01T00:00:00Z",
		Limit:          20,
	})
	s.EqualError((&ca.CertListCmd{Status: "Nope"}).Run(s.Ctl), "invalid status: Nope")
}

func (s *testSuiteGrpc) Test_CertSignCmd() {
	dir := s.T().TempDir()
	csr := filepath.Join(dir, "edge.csr")
	const request = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBtest\n-----END CERTIFICATE REQUEST-----\n"
	s.Require().NoError(os.WriteFile(csr, []byte(request), 0600))

	signed := testCertificate()
	signed.Label = "edge-1"
	s.MockCA.SetResponse(&pb.CertificateResponse{Certificate: signed})
	out := filepath.Join(dir, "edge.pem")
	a := ca.CertSignCmd{
		Scope:    ca.Scope{Project: "7"},
		Profile:  "server",
		Csr:      csr,
		Issuer:   "issuing",
		SAN:      []string{"edge.example.com", "10.0.0.7"},
		NotAfter: "2026-04-01T00:00:00Z",
		Label:    "edge-1",
		Out:      out,
	}
	s.Require().NoError(a.Run(s.Ctl))
	s.CapturePrint()
	s.sent(&pb.SignCertificateRequest{
		ProjectID:     "7",
		Profile:       "server",
		IssuerLabel:   "issuing",
		RequestFormat: pb.EncodingFormat_PEM,
		Request:       []byte(request),
		SAN:           []string{"edge.example.com", "10.0.0.7"},
		NotAfter:      "2026-04-01T00:00:00Z",
		Label:         "edge-1",
	})
	written, err := os.ReadFile(out)
	s.Require().NoError(err)
	s.Equal(testPEM, string(written))

	// a certificate file is not replaced, and nothing is signed for it
	before := s.LastRequest()
	s.EqualError(a.Run(s.Ctl), "file exists and is not replaced: "+out)
	s.Same(before, s.LastRequest(), "no call was made")

	// without a file the certificate is printed only
	a.Out = ""
	s.Ctl.O = "json"
	s.Out.Reset()
	s.Require().NoError(a.Run(s.Ctl))
	s.CapturePrint()
	s.Ctl.O = ""

	s.MockCA.Err = httperror.NewGrpc(codes.InvalidArgument, "profile server is a CA profile")
	defer func() { s.MockCA.Err = nil }()
	a.Out = filepath.Join(dir, "refused.pem")
	s.EqualError(a.Run(s.Ctl), "bad_request: profile server is a CA profile")
	s.NoFileExists(a.Out, "a refused request writes no file")

	a.Csr = filepath.Join(dir, "missing.csr")
	s.ErrorContains(a.Run(s.Ctl), "unable to read the certificate request")
}

func (s *testSuiteGrpc) Test_CertRevokeCmd() {
	revoked := testCertificate()
	revoked.Status = pb.CertificateStatus_Revoked
	s.MockCA.SetResponse(&pb.RevokedCertificateResponse{
		Revoked: &pb.RevokedCertificate{
			Certificate: revoked,
			RevokedAt:   "2026-02-01T00:00:00Z",
			Reason:      pb.ReasonCode_KeyCompromise,
		},
	})
	a := ca.CertRevokeCmd{
		Scope:      ca.Scope{Project: "7"},
		IKID:       "0a1b2c",
		Serial:     "98765",
		Reason:     "KeyCompromise",
		ReasonText: "the key was on a lost laptop",
	}
	s.Require().NoError(a.Run(s.Ctl))
	s.CapturePrint()
	s.sent(&pb.RevokeCertificateRequest{
		ProjectID: "7",
		IssuerSerial: &pb.IssuerSerial{
			IKID:         "0a1b2c",
			SerialNumber: "98765",
		},
		Reason:     pb.ReasonCode_KeyCompromise,
		ReasonText: "the key was on a lost laptop",
	})

	// by ID, with no reason given
	byID := ca.CertRevokeCmd{ID: "30"}
	s.Require().NoError(byID.Run(s.Ctl))
	s.sent(&pb.RevokeCertificateRequest{ID: "30"})
	byID.Reason = "Unspecified"
	s.Require().NoError(byID.Run(s.Ctl))

	s.EqualError((&ca.CertRevokeCmd{}).Run(s.Ctl), "certificate ID, --skid or --ikid with --serial is required")
	s.EqualError((&ca.CertRevokeCmd{Serial: "98765"}).Run(s.Ctl), "--ikid and --serial are used together")
	s.EqualError((&ca.CertRevokeCmd{ID: "30", Reason: "Nope"}).Run(s.Ctl), "invalid reason: Nope")

	s.MockCA.Err = httperror.NewGrpc(codes.NotFound, "certificate not found")
	defer func() { s.MockCA.Err = nil }()
	s.EqualError(byID.Run(s.Ctl), "not_found: certificate not found")
}

func (s *testSuiteGrpc) Test_CrlGetPublishCmds() {
	crl := &pb.Crl{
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
	s.MockCA.SetResponse(&pb.CrlResponse{Crl: crl})
	out := filepath.Join(s.T().TempDir(), "issuing.crl.pem")
	s.Require().NoError((&ca.CrlGetCmd{IKID: "0a1b2c", Out: out}).Run(s.Ctl))
	s.CapturePrint()
	s.sent(&pb.GetCrlRequest{IKID: "0a1b2c"})
	written, err := os.ReadFile(out)
	s.Require().NoError(err)
	s.Equal(crl.Pem, string(written))

	s.MockCA.SetResponse(&pb.CrlsResponse{Crls: []*pb.Crl{crl}})
	publish := &ca.CrlPublishCmd{Scope: ca.Scope{Project: "7"}, IKID: "0a1b2c", Force: true}
	s.runPrinted(func() error { return publish.Run(s.Ctl) }, &pb.PublishCrlsRequest{
		ProjectID: "7",
		IKID:      "0a1b2c",
		Force:     true,
	})
}

func (s *testSuiteGrpc) Test_CrlImportCmd() {
	dir := s.T().TempDir()
	der := []byte{0x30, 0x03, 0x02, 0x01, 0x05}
	crlPEM := string(pem.EncodeToMemory(&pem.Block{Type: "X509 CRL", Bytes: der}))
	file := filepath.Join(dir, "l1.crl")
	s.Require().NoError(os.WriteFile(file, der, 0600))

	s.MockCA.SetResponse(&pb.CrlResponse{Crl: &pb.Crl{
		ID:         "41",
		OrgID:      "5",
		IssuerID:   "11",
		IKID:       "0ff11e",
		Number:     "7",
		ThisUpdate: "2026-01-02T00:00:00Z",
		NextUpdate: "2026-02-01T00:00:00Z",
		Issuer:     "CN=Corp Offline L1",
		Pem:        crlPEM,
	}})
	a := ca.CrlImportCmd{File: file}
	s.Require().NoError(a.Run(s.Ctl))
	s.CapturePrint()
	s.sent(&pb.ImportCrlRequest{Crl: crlPEM})
	s.Ctl.O = "json"
	s.Out.Reset()
	s.Require().NoError(a.Run(s.Ctl))
	s.CapturePrint()
	s.Ctl.O = ""

	s.MockCA.Err = httperror.NewGrpc(codes.NotFound, "no upstream CA of the org signed the CRL")
	defer func() { s.MockCA.Err = nil }()
	s.EqualError(a.Run(s.Ctl), "not_found: no upstream CA of the org signed the CRL")
	a.File = filepath.Join(dir, "missing.crl")
	s.ErrorContains(a.Run(s.Ctl), "unable to read the CRL")
}

// Test_RefusedCalls checks that every command returns the error of the
// server, and writes no file for a refused signing step
func (s *testSuiteGrpc) Test_RefusedCalls() {
	csr := s.tempFile("l2.csr", testCSR)
	cert := s.tempFile("l2.pem", testPEM)
	crl := s.tempFile("l1.crl", string([]byte{0x30, 0x03, 0x02, 0x01, 0x05}))
	dir := s.T().TempDir()
	files := cliflags.SignedFiles{
		Certificate:   filepath.Join(dir, "l2.pem"),
		Intermediates: filepath.Join(dir, "l2.chain.pem"),
		Root:          filepath.Join(dir, "l2.root.pem"),
	}
	ref := ca.CeremonyRef{ID: "60"}
	cmds := map[string]interface{ Run(app command.App) error }{
		"issuer get":         &ca.IssuerGetCmd{ID: "10"},
		"issuer register":    &ca.IssuerRegisterCmd{Label: "l2", Type: "Issuing", SubjectFlags: cliflags.SubjectFlags{CN: "Corp L2 CA"}},
		"issuer import":      &ca.IssuerImportCmd{Label: "l2", Type: "Issuing", Certificate: cert, KeyURI: "pkcs11:object=l2"},
		"issuer request":     &ca.IssuerRequestCmd{ID: "12", Out: filepath.Join(dir, "l2.csr")},
		"issuer sign":        &ca.IssuerSignCmd{Issuer: "11", Profile: "issuing_ca", Request: csr, SignedFiles: files},
		"issuer activate":    &ca.IssuerActivateCmd{ID: "12", Certificate: cert},
		"issuer delete":      &ca.IssuerDeleteCmd{ID: "12"},
		"issuer archive":     &ca.IssuerArchiveCmd{ID: "10"},
		"ceremony create":    &ca.IssuerDestroyCmd{ID: "10", CeremonyFlags: ca.CeremonyFlags{Ceremony: true}},
		"ceremony approve":   &ca.CeremonyApproveCmd{CeremonyRef: ref, Digest: "9f2c4e6a"},
		"ceremony reject":    &ca.CeremonyRejectCmd{CeremonyRef: ref},
		"ceremony cancel":    &ca.CeremonyCancelCmd{CeremonyRef: ref},
		"ceremony execute":   &ca.CeremonyExecuteCmd{CeremonyRef: ref},
		"ceremony execute 2": &ca.CeremonyExecuteCmd{CeremonyRef: ref, SignedFiles: files},
		"policy set":         &ca.PolicySetCmd{Approvals: 2},
		"profile get":        &ca.ProfileGetCmd{Label: "server"},
		"profile register":   &ca.ProfileRegisterCmd{ProfileSource: cliflags.ProfileSource{Template: "server"}},
		"profile delete":     &ca.ProfileDeleteCmd{ID: "20"},
		"crl get":            &ca.CrlGetCmd{IKID: "0a1b2c", Out: filepath.Join(dir, "issuing.crl.pem")},
		"crl import":         &ca.CrlImportCmd{File: crl},
	}
	s.MockCA.Err = httperror.NewGrpc(codes.PermissionDenied, "the caller is not an Admin of the org")
	defer func() { s.MockCA.Err = nil }()
	for name, cmd := range cmds {
		s.EqualError(cmd.Run(s.Ctl), "forbidden: the caller is not an Admin of the org", name)
	}
	for _, file := range []string{files.Certificate, files.Intermediates, files.Root, filepath.Join(dir, "l2.csr"), filepath.Join(dir, "issuing.crl.pem")} {
		s.NoFileExists(file, "a refused call releases its reservation")
	}

	// the CA is served over gRPC only: -H is refused before any call
	cmds["issuer list"] = &ca.IssuerListCmd{}
	cmds["ceremony list"] = &ca.CeremonyListCmd{}
	cmds["ceremony get"] = &ca.CeremonyGetCmd{CeremonyRef: ref}
	cmds["policy get"] = &ca.PolicyGetCmd{}
	cmds["providers"] = &ca.KeyProvidersCmd{}
	cmds["metadata"] = &ca.MetadataCmd{}
	cmds["summary"] = &ca.SummaryCmd{}
	cmds["root register"] = &ca.RootRegisterCmd{Certificate: cert}
	cmds["profile list"] = &ca.ProfileListCmd{}
	cmds["profile templates"] = &ca.ProfileTemplatesCmd{}
	cmds["cert list"] = &ca.CertListCmd{}
	cmds["cert sign"] = &ca.CertSignCmd{Profile: "server", Csr: csr}
	cmds["cert revoke"] = &ca.CertRevokeCmd{ID: "30"}
	cmds["crl publish"] = &ca.CrlPublishCmd{}
	cmds["policy set ceremony"] = &ca.PolicySetCmd{Approvals: 2, CeremonyFlags: ca.CeremonyFlags{Ceremony: true}}
	s.Ctl.HTTP = true
	defer func() { s.Ctl.HTTP = false }()
	for name, cmd := range cmds {
		s.EqualError(cmd.Run(s.Ctl), "CA endpoint is allowed only over gRPC", name)
	}
}
