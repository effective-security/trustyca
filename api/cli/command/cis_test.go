package command_test

import (
	"encoding/pem"
	"os"
	"path/filepath"

	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/api/cli/command"
	"github.com/effective-security/trustyca/api/pb"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

const testCertPEM = "-----BEGIN CERTIFICATE-----\nMIIBtest\n-----END CERTIFICATE-----\n"

func cisCertificate() *pb.Certificate {
	return &pb.Certificate{
		ID:           "30",
		SKID:         "ee00ee",
		IKID:         "0a1b2c",
		SerialNumber: "98765",
		NotBefore:    "2026-01-01T00:00:00Z",
		NotAfter:     "2026-04-01T00:00:00Z",
		Subject:      "CN=edge.example.com",
		Issuer:       "CN=Corp Issuing CA",
		Sha256:       "cafe01",
		Pem:          testCertPEM,
		Status:       pb.CertificateStatus_Active,
		CreatedAt:    "2026-01-01T00:00:00Z",
	}
}

// runPrintedCIS runs a command of the CIS in the table and the JSON
// format, captures the output for the golden file, and checks the error of
// a failed call
func (s *testSuiteGrpc) runPrintedCIS(run func() error) {
	err := run()
	s.Require().NoError(err)
	s.CapturePrint()

	s.Ctl.O = "json"
	s.Out.Reset()
	err = run()
	s.Require().NoError(err)
	s.CapturePrint()
	s.Ctl.O = ""

	s.MockCIS.Err = httperror.NewGrpc(codes.NotFound, "certificate not found")
	defer func() { s.MockCIS.Err = nil }()
	err = run()
	s.EqualError(err, "not_found: certificate not found")
}

func (s *testSuiteGrpc) Test_CertGetCmd() {
	s.MockCIS.SetResponse(&pb.CertificateResponse{Certificate: cisCertificate()})
	a := command.CertGetCmd{CertSelector: command.CertSelector{IKID: "0a1b2c", Serial: "98765"}}
	s.runPrintedCIS(func() error { return a.Run(s.Ctl) })

	s.EqualError((&command.CertGetCmd{}).Run(s.Ctl), "certificate ID, --skid, --sha256 or --ikid with --serial is required")
	s.EqualError((&command.CertGetCmd{CertSelector: command.CertSelector{Serial: "98765"}}).Run(s.Ctl), "--ikid and --serial are used together")
}

func (s *testSuiteGrpc) Test_CertStatusCmd() {
	s.MockCIS.SetResponse(&pb.CertificateStatusResponse{
		IKID:         "0a1b2c",
		SerialNumber: "98765",
		Status:       pb.CertificateStatus_Revoked,
		NotAfter:     "2026-04-01T00:00:00Z",
		RevokedAt:    "2026-02-01T00:00:00Z",
		Reason:       pb.ReasonCode_KeyCompromise,
	})
	a := command.CertStatusCmd{CertSelector: command.CertSelector{SKID: "ee00ee"}}
	s.runPrintedCIS(func() error { return a.Run(s.Ctl) })

	s.MockCIS.SetResponse(&pb.CertificateStatusResponse{
		IKID:         "0a1b2c",
		SerialNumber: "98765",
		Status:       pb.CertificateStatus_Active,
		NotAfter:     "2026-04-01T00:00:00Z",
	})
	s.Out.Reset()
	s.Require().NoError((&command.CertStatusCmd{CertSelector: command.CertSelector{ID: "30"}}).Run(s.Ctl))
	s.CapturePrint()
}

func (s *testSuiteGrpc) Test_IssuerGetCmd() {
	s.MockCIS.SetResponse(&pb.IssuerInfo{
		Label:       "issuing",
		Type:        pb.AuthorityType_Issuing,
		Status:      pb.IssuerStatus_Active,
		SKID:        "0a1b2c",
		Subject:     "CN=Corp Issuing CA",
		NotBefore:   "2026-01-01T00:00:00Z",
		NotAfter:    "2031-01-01T00:00:00Z",
		Certificate: testCertPEM,
		CrlURL:      "http://localhost:8880/v1/crl/0a1b2c",
		OcspURL:     "http://localhost:8880/v1/ocspi/0a1b2c",
		AiaURL:      "http://localhost:8880/v1/cert/0a1b2c",
	})
	a := command.IssuerGetCmd{IKID: "0a1b2c"}
	s.runPrintedCIS(func() error { return a.Run(s.Ctl) })
}

func (s *testSuiteGrpc) Test_CrlGetCmd() {
	s.MockCIS.SetResponse(&pb.CrlResponse{Crl: &pb.Crl{
		ID:         "40",
		IssuerID:   "10",
		IKID:       "0a1b2c",
		Number:     "4",
		ThisUpdate: "2026-01-02T00:00:00Z",
		NextUpdate: "2026-01-04T00:00:00Z",
		Issuer:     "CN=Corp Issuing CA",
		Pem:        "-----BEGIN X509 CRL-----\nMIIBcrl\n-----END X509 CRL-----\n",
	}})
	a := command.CrlGetCmd{IKID: "0a1b2c"}
	s.runPrintedCIS(func() error { return a.Run(s.Ctl) })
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
	a := command.CrlImportCmd{File: file}
	s.Require().NoError(a.Run(s.Ctl))
	s.CapturePrint()
	s.True(proto.Equal(&pb.ImportCrlRequest{Crl: crlPEM}, s.LastRequest()), s.LastRequest())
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

func (s *testSuiteGrpc) Test_RootListCmd() {
	s.MockCIS.SetResponse(&pb.RootsResponse{Roots: []*pb.RootCertificate{{
		ID:        "50",
		OrgID:     "5",
		SKID:      "r00t",
		NotBefore: "2020-01-01T00:00:00Z",
		NotAfter:  "2040-01-01T00:00:00Z",
		Subject:   "CN=Test Org Root CA",
		Sha256:    "beef",
		Trust:     pb.Trust_Private,
		Pem:       testCertPEM,
		CreatedAt: "2026-01-01T00:00:00Z",
	}}})
	a := command.RootListCmd{Org: "5", Limit: 10}
	s.runPrintedCIS(func() error { return a.Run(s.Ctl) })
}

func (s *testSuiteGrpc) Test_CertSignCmd() {
	dir := s.T().TempDir()
	csr := filepath.Join(dir, "edge.csr")
	const request = "-----BEGIN CERTIFICATE REQUEST-----\nMIIBtest\n-----END CERTIFICATE REQUEST-----\n"
	s.Require().NoError(os.WriteFile(csr, []byte(request), 0600))

	signed := cisCertificate()
	signed.OrgID = "5"
	signed.ProjectID = "7"
	signed.Profile = "server"
	signed.Label = "edge-1"
	s.MockCA.SetResponse(&pb.CertificateResponse{Certificate: signed})
	out := filepath.Join(dir, "edge.pem")
	a := command.CertSignCmd{
		Profile:  "server",
		Csr:      csr,
		Project:  "7",
		Issuer:   "issuing",
		SAN:      []string{"edge.example.com", "10.0.0.7"},
		NotAfter: "2026-04-01T00:00:00Z",
		Label:    "edge-1",
		Out:      out,
	}
	s.Require().NoError(a.Run(s.Ctl))
	s.CapturePrint()
	s.True(proto.Equal(&pb.SignCertificateRequest{
		ProjectID:     "7",
		Profile:       "server",
		IssuerLabel:   "issuing",
		RequestFormat: pb.EncodingFormat_PEM,
		Request:       []byte(request),
		SAN:           []string{"edge.example.com", "10.0.0.7"},
		NotAfter:      "2026-04-01T00:00:00Z",
		Label:         "edge-1",
	}, s.LastRequest()), s.LastRequest())
	written, err := os.ReadFile(out)
	s.Require().NoError(err)
	s.Equal(testCertPEM, string(written))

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
	_, err = os.Stat(a.Out)
	s.ErrorIs(err, os.ErrNotExist, "a refused request writes no file")

	a.Csr = filepath.Join(dir, "missing.csr")
	s.ErrorContains(a.Run(s.Ctl), "unable to read the certificate request")
}

func (s *testSuiteGrpc) Test_CertRevokeCmd() {
	revoked := cisCertificate()
	revoked.Status = pb.CertificateStatus_Revoked
	s.MockCA.SetResponse(&pb.RevokedCertificateResponse{
		Revoked: &pb.RevokedCertificate{
			Certificate: revoked,
			RevokedAt:   "2026-02-01T00:00:00Z",
			Reason:      pb.ReasonCode_KeyCompromise,
		},
	})
	a := command.CertRevokeCmd{
		CertSelector: command.CertSelector{IKID: "0a1b2c", Serial: "98765"},
		Project:      "7",
		Reason:       "KeyCompromise",
		ReasonText:   "the key was on a lost laptop",
	}
	s.Require().NoError(a.Run(s.Ctl))
	s.CapturePrint()
	s.True(proto.Equal(&pb.RevokeCertificateRequest{
		ProjectID: "7",
		IssuerSerial: &pb.IssuerSerial{
			IKID:         "0a1b2c",
			SerialNumber: "98765",
		},
		Reason:     pb.ReasonCode_KeyCompromise,
		ReasonText: "the key was on a lost laptop",
	}, s.LastRequest()), s.LastRequest())

	// by ID, with no reason given
	byID := command.CertRevokeCmd{CertSelector: command.CertSelector{ID: "30"}}
	s.Require().NoError(byID.Run(s.Ctl))
	s.True(proto.Equal(&pb.RevokeCertificateRequest{ID: "30"}, s.LastRequest()), s.LastRequest())
	byID.Reason = "Unspecified"
	s.Require().NoError(byID.Run(s.Ctl))

	s.EqualError((&command.CertRevokeCmd{}).Run(s.Ctl), "certificate ID, --skid, --sha256 or --ikid with --serial is required")
	s.EqualError((&command.CertRevokeCmd{CertSelector: command.CertSelector{Sha256: "cafe01"}}).Run(s.Ctl),
		"a revocation names the certificate by ID, --skid or --ikid with --serial")
	s.EqualError((&command.CertRevokeCmd{CertSelector: command.CertSelector{ID: "30"}, Reason: "Nope"}).Run(s.Ctl), "invalid reason: Nope")

	s.MockCA.Err = httperror.NewGrpc(codes.NotFound, "certificate not found")
	defer func() { s.MockCA.Err = nil }()
	s.EqualError(byID.Run(s.Ctl), "not_found: certificate not found")
}
