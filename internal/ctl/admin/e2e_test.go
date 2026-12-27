package admin_test

import (
	"bytes"
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/mldsa"
	"crypto/rand"
	"crypto/rsa"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/json"
	"encoding/pem"
	"net"
	"os"
	"path/filepath"
	"slices"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/trustyca/server/service/backend"

	"github.com/alecthomas/kong"
	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/xhttp/identity"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/cliflags"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/ctl"
	"github.com/effective-security/trustyca/internal/ctl/admin"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/appcontainer"
	adminsvc "github.com/effective-security/trustyca/server/service/admin"
	"github.com/effective-security/trustyca/tests/testutils"
	xctl "github.com/effective-security/x/ctl"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
	"google.golang.org/grpc"
)

// The hierarchy the test onboards: the root of the org and the issuing CA
// it signs, with the CA profiles of the catalog
const (
	e2eRootLabel   = "root"
	e2eRootProfile = "root_ca"
	e2eCAProfile   = "issuing_ca"
	e2eIssuerLabel = "issuing"
	e2eOCSPProfile = "ocsp"
	// e2eRole is the role of the operator's DPoP token on the WFE
	e2eRole = "trustyca-admin"
	// e2eTokenOrg is the org the operator's login selected, which is not the
	// scope of its requests. The test names the fixture org explicitly.
	e2eTokenOrg = "1"
)

// TestCA_EndToEnd runs the CA and Admin services of the app container over
// the configured database and drives them with the CTL commands as the
// trustyca-admin identity. The service starts with no issuer: the test
// onboards a new org with a root and an issuing CA of its own and profiles
// copied from the catalog, signs a certificate of the issuing CA through
// the API, then lists, reads, revokes, publishes and archives through the
// commands, and runs the ceremony that signs the issuing CA of a second org
// with files. The data protection seed is the environment's, as for every
// process that uses the dev DB.
func TestCA_EndToEnd(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	ctx := context.Background()

	closer := appcontainer.NewCloser(4)
	t.Cleanup(func() { assert.NoError(t, closer.Close(), "the container of the test does not close") })
	container, err := appcontainer.NewContainerFactory(closer).
		WithConfigurationProvider(func() (*config.Configuration, error) {
			return testutils.LoadConfig("UNIT_TEST")
		}).
		CreateContainerWithDependencies()
	require.NoError(t, err)
	var provider db.Provider
	require.NoError(t, container.Invoke(func(p db.Provider) { provider = p }))

	server, err := gserver.Start("CTLTest", &gserver.Config{
		ListenURLs: []string{testutils.CreateURL("http", "")},
		Services:   []string{backend.ServiceName, adminsvc.ServiceName},
	}, container, map[string]gserver.ServiceFactory{
		backend.ServiceName:  backend.Factory,
		adminsvc.ServiceName: adminsvc.Factory,
	})
	require.NoError(t, err)
	t.Cleanup(server.Close)
	addr := operatorServer(t, server.Service(adminsvc.ServiceName).(privpb.AdminServer))

	// Verify the resulting rows and issue test leaves directly in process,
	// outside the listener used by CTL.
	signing := server.Service(backend.ServiceName).(privpb.BackendServer)
	ra := identity.NewIdentity("trustyca-ra", "spiffe://trustyca/ra", "", nil, "", "", identity.MethodCertificate)
	serviceCtx := authctx.NewTrustyCtx(ctx, identity.NewRequestContext(ra, "/test"))

	// the CTL
	var out bytes.Buffer
	cli := &ctl.Cli{
		Version: xctl.VersionFlag("test"),
		Storage: t.TempDir(),
	}
	cli.WithWriter(&out).WithErrWriter(&out)
	parser, err := kong.New(cli, kong.Name("trustycactl-test"), kong.Writers(&out, &out), xctl.BoolPtrMapper)
	require.NoError(t, err)
	_, err = parser.Parse([]string{"-s", addr, "--storage", cli.Storage})
	require.NoError(t, err)
	run := func(cmd interface{ Run(admin.App) error }) string {
		t.Helper()
		out.Reset()
		require.NoError(t, cmd.Run(cli))
		return out.String()
	}
	runJSON := func(cmd interface{ Run(admin.App) error }, res any) {
		t.Helper()
		cli.O = "json"
		defer func() { cli.O = "" }()
		require.NoError(t, json.Unmarshal([]byte(run(cmd)), res))
	}

	// the org of the test
	ownerID := provider.NextID()
	login := &model.Login{
		ID:         ownerID,
		ExternalID: ownerID.String(),
		Name:       "CTL Owner",
		Email:      ownerID.String() + "@example.com",
		Provider:   pb.IDP_Github,
	}
	_, owner, err := provider.LoginUser(ctx, login)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = provider.DeleteUserByEmail(ctx, login.Email) })
	org, err := provider.RegisterOrg(ctx, &model.Org{Name: "CTL Org"}, owner.ID.UInt64())
	require.NoError(t, err)
	testutils.CleanupOrg(t, provider, org.ID.UInt64())
	orgID := org.ID.String()

	// a deployment starts with no issuer: a new org has no issuer, no trust
	// anchor and no profile
	var issuers pb.IssuersResponse
	runJSON(&admin.IssuerListCmd{Org: orgID}, &issuers)
	assert.Empty(t, issuers.Issuers)
	var roots pb.RootsResponse
	runJSON(&admin.RootListCmd{Org: orgID}, &roots)
	assert.Empty(t, roots.Roots)
	profiles, err := signing.ListProfiles(serviceCtx, &privpb.ListProfilesRequest{OrgID: orgID})
	require.NoError(t, err)
	assert.Empty(t, profiles.Profiles)
	out.Reset()
	err = (&admin.IssuerGetCmd{OrgScope: admin.OrgScope{Org: orgID}, Label: e2eRootLabel}).Run(cli)
	assert.EqualError(t, err, "not_found: issuer not found: "+e2eRootLabel)

	// the onboarding. The key providers that take the key of each tier of
	// the org, in the order of the preference
	var providers pb.KeyProvidersResponse
	runJSON(&admin.KeyProvidersCmd{OrgFilter: admin.OrgFilter{Org: orgID}, Type: "Root"}, &providers)
	require.NotEmpty(t, providers.Providers)
	assert.Equal(t, "root", providers.Providers[0].Name)
	runJSON(&admin.KeyProvidersCmd{OrgFilter: admin.OrgFilter{Org: orgID}, Type: "Issuing"}, &providers)
	require.NotEmpty(t, providers.Providers)
	assert.Equal(t, "issuing", providers.Providers[0].Name)
	// the public addresses the server offers for the issuers
	// (ca.issuer_urls of the dev configuration): the routes of its aia
	// listener, with no list, so the addresses of the test are accepted
	var metadata pb.ServerMetadata
	runJSON(&admin.MetadataCmd{Org: orgID}, &metadata)
	require.NotNil(t, metadata.IssuerURLs)
	assert.Equal(t, pb.IssuerURLMode_Suggested, metadata.IssuerURLs.AiaURL.Mode)
	assert.Equal(t, "http://localhost:8888/v1/cert/:ISSUER_ID", metadata.IssuerURLs.AiaURL.Default)
	assert.Equal(t, "http://localhost:8888/v1/ocspi/:ISSUER_ID", metadata.IssuerURLs.OcspURL.Default)
	assert.Equal(t, "http://localhost:8888/v1/crl/:ISSUER_ID", metadata.IssuerURLs.CrlURL.Default)
	assert.Empty(t, metadata.IssuerURLs.CrlURL.Allowed)
	assert.Contains(t, run(&admin.MetadataCmd{}), "Suggested")

	// the profiles are copies of the templates of the catalog, bound to the
	// issuers of the org
	copyTemplate := func(template, issuerLabel string) *pb.CertProfile {
		t.Helper()
		var res pb.CertProfile
		runJSON(&admin.ProfileRegisterCmd{
			OrgScope: admin.OrgScope{Org: orgID},
			Template: template,
			Issuer:   issuerLabel,
		}, &res)
		t.Cleanup(func() { _, _ = provider.DeleteProfile(ctx, org.ID.UInt64(), mustID(t, res.ID)) })
		assert.Equal(t, template, res.Label)
		assert.Equal(t, template, res.Template)
		return &res
	}
	removeIssuer := func(orgValue uint64, orgStr, id string) {
		// the key is destroyed in its provider through the service, then
		// the rows are removed; the CRL follows the issuer
		_, _ = signing.UpdateIssuer(serviceCtx, &privpb.UpdateIssuerRequest{OrgID: orgStr, ID: id, Status: pb.IssuerStatus_Archived})
		_, _ = signing.UpdateIssuer(serviceCtx, &privpb.UpdateIssuerRequest{OrgID: orgStr, ID: id, Status: pb.IssuerStatus_Destroyed})
		_, _ = provider.DeleteIssuer(ctx, orgValue, mustID(t, id))
	}

	// the root signs itself with a profile that binds to any issuer
	rootProfile := copyTemplate(e2eRootProfile, "")
	assert.Equal(t, model.AnyIssuerLabel, rootProfile.IssuerLabel, "as the template")
	var root pb.Issuer
	runJSON(&admin.IssuerRegisterCmd{
		OrgScope:     admin.OrgScope{Org: orgID},
		Label:        e2eRootLabel,
		Type:         "Root",
		SubjectFlags: cliflags.SubjectFlags{CN: "CTL Org Root CA", Organization: "CTL Org"},
		Profile:      e2eRootProfile,
	}, &root)
	t.Cleanup(func() {
		removeIssuer(org.ID.UInt64(), orgID, root.ID)
		anchors, err := signing.ListRoots(serviceCtx, &privpb.ListRootsRequest{OrgID: orgID})
		if err == nil {
			for _, r := range anchors.Roots {
				_, _ = provider.DeleteRoot(ctx, org.ID.UInt64(), mustID(t, r.ID))
			}
		}
	})
	require.Equal(t, pb.IssuerStatus_Active, root.Status)
	assert.Equal(t, orgID, root.OrgID)
	assert.Equal(t, pb.AuthorityType_Root, root.Type)
	assert.Empty(t, root.ParentID)
	assert.Empty(t, root.IKID, "a self-signed certificate names no issuer key")
	assert.Equal(t, "root", root.KeyProvider, "the first provider that takes a root")
	rootCert, err := certutil.ParseFromPEM([]byte(root.Certificate))
	require.NoError(t, err)
	// the certificate of a root names no issuer certificate and no CRL
	assert.Empty(t, rootCert.IssuingCertificateURL)
	assert.Empty(t, rootCert.CRLDistributionPoints)
	// its trust anchor is registered with it
	runJSON(&admin.RootListCmd{Org: orgID}, &roots)
	require.Len(t, roots.Roots, 1)
	assert.Equal(t, root.SKID, roots.Roots[0].SKID)
	assert.Equal(t, orgID, roots.Roots[0].OrgID)

	// the issuing CA: the root signs it in the same org, with the CA profile
	// bound to the root, and it signs the responder of its OCSP answers
	// with a profile it allows
	caProfile := copyTemplate(e2eCAProfile, e2eRootLabel)
	assert.Equal(t, e2eRootLabel, caProfile.IssuerLabel)
	ocspProfile := copyTemplate(e2eOCSPProfile, "")
	assert.Equal(t, model.AnyIssuerLabel, ocspProfile.IssuerLabel)
	registerIssuing := func() *admin.IssuerRegisterCmd {
		return &admin.IssuerRegisterCmd{
			OrgScope: admin.OrgScope{Org: orgID},
			Label:    e2eIssuerLabel,
			Type:     "Issuing",
			SubjectFlags: cliflags.SubjectFlags{
				CN:           "CTL Org Issuing CA",
				Organization: "CTL Org",
			},
			Parent:  root.ID,
			Profile: e2eCAProfile,
			IssuerSettings: cliflags.IssuerSettings{
				CrlURL:          "http://localhost:8880/v1/crl/${ISSUER_ID}",
				OcspURL:         "http://localhost:8880/v1/ocspi/${ISSUER_ID}",
				CrlExpiry:       "48h",
				OcspExpiry:      "1h",
				OcspProfile:     e2eOCSPProfile,
				AllowedProfiles: []string{e2eOCSPProfile},
			},
		}
	}
	var issuer pb.Issuer
	runJSON(registerIssuing(), &issuer)
	t.Cleanup(func() { removeIssuer(org.ID.UInt64(), orgID, issuer.ID) })
	assert.Equal(t, pb.IssuerStatus_Active, issuer.Status)
	assert.Equal(t, pb.AuthorityType_Issuing, issuer.Type)
	assert.Equal(t, root.ID, issuer.ParentID)
	assert.Equal(t, root.SKID, issuer.IKID, "signed by the root of the org")
	assert.Equal(t, "issuing", issuer.KeyProvider, "the first provider that takes an issuing CA")
	assert.Equal(t, []string{e2eOCSPProfile}, issuer.Config.AllowedProfiles)
	issuerCert, err := certutil.ParseFromPEM([]byte(issuer.Certificate))
	require.NoError(t, err)
	require.NoError(t, issuerCert.CheckSignatureFrom(rootCert))
	assert.True(t, issuerCert.IsCA)
	assert.Equal(t, 0, issuerCert.MaxPathLen, "the issuing CA signs no subordinate")
	assert.Empty(t, issuer.Intermediates, "the root signed")
	assert.Equal(t, root.Certificate, issuer.Root)
	// a second issuer with the label is refused
	out.Reset()
	assert.EqualError(t, registerIssuing().Run(cli), "conflict: issuer label is already registered: "+e2eIssuerLabel+": ReplaceID "+issuer.ID+" replaces its active issuer")

	// the profiles of the certificates the issuing CA signs
	for _, template := range []string{"server", "client", "peer", "data_encryption"} {
		leafProfile := copyTemplate(template, e2eIssuerLabel)
		assert.Equal(t, e2eIssuerLabel, leafProfile.IssuerLabel)
	}
	profiles, err = signing.ListProfiles(serviceCtx, &privpb.ListProfilesRequest{OrgID: orgID})
	require.NoError(t, err)
	byLabel := map[string]string{}
	for _, p := range profiles.Profiles {
		byLabel[p.Label] = p.IssuerLabel
	}
	assert.Equal(t, map[string]string{
		"client":          e2eIssuerLabel,
		"data_encryption": e2eIssuerLabel,
		e2eCAProfile:      e2eRootLabel,
		e2eOCSPProfile:    model.AnyIssuerLabel,
		"peer":            e2eIssuerLabel,
		e2eRootProfile:    model.AnyIssuerLabel,
		"server":          e2eIssuerLabel,
	}, byLabel)
	printed := run(&admin.ProfileListCmd{OrgFilter: admin.OrgFilter{Org: orgID}})
	assert.Contains(t, printed, "server")
	printed = run(&admin.ProfileGetCmd{OrgScope: admin.OrgScope{Org: orgID}, Label: "ocsp"})
	assert.Contains(t, printed, "ocsp signing")

	// the profile catalog of the server (ca.profile_catalog of the dev
	// configuration): its templates, and the copy of one with the label,
	// the issuer and the expiry of the flags
	var templates pb.ProfileTemplatesResponse
	runJSON(&admin.ProfileTemplatesCmd{Org: orgID}, &templates)
	require.Len(t, templates.Templates, 15)
	names := make([]string, 0, len(templates.Templates))
	for _, tpl := range templates.Templates {
		names = append(names, tpl.Label)
		assert.Empty(t, tpl.ID, tpl.Label)
		assert.Empty(t, tpl.OrgID, tpl.Label)
	}
	assert.True(t, slices.IsSorted(names), "in the order of the names: %v", names)
	assert.Contains(t, names, "code_sign")
	printed = run(&admin.ProfileTemplatesCmd{Org: orgID})
	assert.Contains(t, printed, "shaken_delegated_ca")
	assert.Contains(t, printed, "path length 2")

	var signer pb.CertProfile
	runJSON(&admin.ProfileRegisterCmd{
		OrgScope:    admin.OrgScope{Org: orgID},
		Template:    "code_sign",
		Label:       "signer",
		Issuer:      e2eIssuerLabel,
		Description: "release signing",
		Expiry:      "720h",
	}, &signer)
	t.Cleanup(func() { _, _ = provider.DeleteProfile(ctx, org.ID.UInt64(), mustID(t, signer.ID)) })
	assert.Equal(t, orgID, signer.OrgID)
	assert.Equal(t, "signer", signer.Label)
	assert.Equal(t, e2eIssuerLabel, signer.IssuerLabel)
	assert.Equal(t, "code_sign", signer.Template)
	assert.Equal(t, "release signing", signer.Description)
	assert.Equal(t, "720h", signer.Expiry)
	assert.Equal(t, []string{"signing", "code signing"}, signer.Usages, "what the flags do not set is the template's")
	// the copy is stored with the name of its template
	stored, err := signing.GetProfile(serviceCtx, &privpb.GetProfileRequest{OrgID: orgID, Label: "signer"})
	require.NoError(t, err)
	assert.Equal(t, signer.ID, stored.ID)
	assert.Equal(t, "code_sign", stored.Template)
	printed = run(&admin.ProfileGetCmd{OrgScope: admin.OrgScope{Org: orgID}, Label: "signer"})
	assert.Regexp(t, `Template\s+│\s+code_sign`, printed)
	// a template the server does not have
	out.Reset()
	err = (&admin.ProfileRegisterCmd{OrgScope: admin.OrgScope{Org: orgID}, Template: "nope", Issuer: e2eIssuerLabel}).Run(cli)
	assert.EqualError(t, err, "bad_request: profile template not found: nope")

	// the issuing CA signs with a copied profile
	csrPEM := newCSR(t, "edge.ctl.example.com")
	signed, err := signing.SignCertificate(serviceCtx, &privpb.SignCertificateRequest{
		OrgID:   orgID,
		Profile: "server",
		Request: csrPEM,
		SAN:     []string{"edge.ctl.example.com"},
		Label:   "edge-1",
	})
	require.NoError(t, err)
	crt := signed.Certificate
	t.Cleanup(func() { _, _ = provider.DeleteCertificate(ctx, org.ID.UInt64(), mustID(t, crt.ID)) })
	assert.Equal(t, issuer.SKID, crt.IKID)
	leaf, err := certutil.ParseFromPEM([]byte(crt.Pem))
	require.NoError(t, err)
	require.NoError(t, leaf.CheckSignatureFrom(issuerCert))
	assert.Equal(t, []string{"http://localhost:8880/v1/crl/" + issuer.SKID}, leaf.CRLDistributionPoints)

	// the certificate through the commands
	var certs pb.CertificatesResponse
	runJSON(&admin.CertListCmd{Org: orgID}, &certs)
	require.Len(t, certs.Certificates, 1)
	assert.Equal(t, crt.ID, certs.Certificates[0].ID)
	runJSON(&admin.CertListCmd{Org: orgID, IKID: issuer.SKID, Status: "Active", Profile: "server"}, &certs)
	require.Len(t, certs.Certificates, 1)
	runJSON(&admin.CertListCmd{Org: orgID, Status: "Revoked"}, &certs)
	assert.Empty(t, certs.Certificates)
	printed = run(&admin.CertGetCmd{Org: orgID, CertSelector: admin.CertSelector{IKID: crt.IKID, Serial: crt.SerialNumber}})
	assert.Contains(t, printed, "edge.ctl.example.com")
	assert.Contains(t, printed, "-----BEGIN CERTIFICATE-----")
	printed = run(&admin.CertRevokeCmd{OrgScope: admin.OrgScope{Org: orgID}, CertSelector: admin.CertSelector{ID: crt.ID}, Reason: "KeyCompromise", ReasonText: "ctl e2e"})
	assert.Contains(t, printed, "Key Compromise")
	runJSON(&admin.CertListCmd{Org: orgID, Status: "Revoked"}, &certs)
	require.Len(t, certs.Certificates, 1)

	// the delegated OCSP responder of the org answers for the revocation
	ocspReq, err := ocsp.CreateRequest(leaf, issuerCert, nil)
	require.NoError(t, err)
	ocspRes, err := signing.SignOCSP(serviceCtx, &pb.OCSPRequest{Der: ocspReq})
	require.NoError(t, err)
	parsed, err := ocsp.ParseResponseForCert(ocspRes.Der, leaf, issuerCert)
	require.NoError(t, err)
	assert.Equal(t, ocsp.Revoked, parsed.Status)
	assert.Equal(t, ocsp.KeyCompromise, parsed.RevocationReason)
	require.NotNil(t, parsed.Certificate, "signed by the delegated responder of the ocsp template")
	assert.NotEqual(t, issuerCert.SubjectKeyId, parsed.Certificate.SubjectKeyId)
	assert.Equal(t, x509.KeyUsageDigitalSignature, parsed.Certificate.KeyUsage)
	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageOCSPSigning}, parsed.Certificate.ExtKeyUsage)

	// the CRL through the commands
	var crls pb.CrlsResponse
	runJSON(&admin.CrlPublishCmd{Org: orgID, IKID: issuer.SKID, Force: true}, &crls)
	require.Len(t, crls.Crls, 1)
	assert.Equal(t, issuer.SKID, crls.Crls[0].IKID)
	var crl pb.CrlResponse
	runJSON(&admin.CrlGetCmd{Org: orgID, IKID: issuer.SKID}, &crl)
	require.NotNil(t, crl.Crl)
	assert.Equal(t, crls.Crls[0].Number, crl.Crl.Number)
	block, _ := pem.Decode([]byte(crl.Crl.Pem))
	require.NotNil(t, block)
	list, err := x509.ParseRevocationList(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, list.CheckSignatureFrom(issuerCert))
	require.Len(t, list.RevokedCertificateEntries, 1)
	assert.Equal(t, leaf.SerialNumber, list.RevokedCertificateEntries[0].SerialNumber)

	// Other packages use the same DB and check their first publication.
	// Only this org's root is due after publishing the issuing CA above.
	var due pb.CrlsResponse
	runJSON(&admin.CrlPublishCmd{Org: orgID}, &due)
	require.Len(t, due.Crls, 1)
	assert.Equal(t, orgID, due.Crls[0].OrgID)
	assert.Equal(t, root.SKID, due.Crls[0].IKID)

	// the lists of the org: the support list of the issuers, newest first
	runJSON(&admin.IssuerListCmd{Org: orgID}, &issuers)
	require.Len(t, issuers.Issuers, 2)
	assert.Equal(t, issuer.ID, issuers.Issuers[0].ID)
	assert.Equal(t, root.ID, issuers.Issuers[1].ID)
	runJSON(&admin.IssuerListCmd{Org: orgID, Type: "Root"}, &issuers)
	require.Len(t, issuers.Issuers, 1)
	assert.Equal(t, root.ID, issuers.Issuers[0].ID)
	runJSON(&admin.IssuerListCmd{Label: e2eIssuerLabel, IDs: []string{issuer.ID}}, &issuers)
	require.Len(t, issuers.Issuers, 1, "every org, by ID")
	assert.Equal(t, orgID, issuers.Issuers[0].OrgID)

	// the usages of the templates: a TLS identity only signs, for any key, and
	// only data_encryption enciphers, for an RSA key
	ecKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rsaKey, err := rsa.GenerateKey(rand.Reader, 2048)
	require.NoError(t, err)
	mldsaKey, err := mldsa.GenerateKey(mldsa.MLDSA65())
	require.NoError(t, err)
	sign := func(profile string, key any) (*pb.CertificateResponse, error) {
		const cn = "usages.ctl.example.com"
		return signing.SignCertificate(serviceCtx, &privpb.SignCertificateRequest{
			OrgID:   orgID,
			Profile: profile,
			Request: csrFor(t, cn, key),
			SAN:     []string{cn},
		})
	}
	issued := []struct {
		profile string
		key     any
		ku      x509.KeyUsage
		eku     []x509.ExtKeyUsage
	}{
		{"server", ecKey, x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		{"client", ecKey, x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageClientAuth}},
		{"peer", ecKey, x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}},
		{"server", rsaKey, x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		{"server", mldsaKey, x509.KeyUsageDigitalSignature, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}},
		{"data_encryption", rsaKey, x509.KeyUsageKeyEncipherment | x509.KeyUsageDataEncipherment, nil},
	}
	for _, tc := range issued {
		res, err := sign(tc.profile, tc.key)
		require.NoError(t, err, tc.profile)
		certID := res.Certificate.ID
		t.Cleanup(func() { _, _ = provider.DeleteCertificate(ctx, org.ID.UInt64(), mustID(t, certID)) })
		crt, err := certutil.ParseFromPEM([]byte(res.Certificate.Pem))
		require.NoError(t, err)
		assert.Equal(t, tc.ku, crt.KeyUsage, tc.profile)
		assert.Equal(t, tc.eku, crt.ExtKeyUsage, tc.profile)
	}
	// a profile that enciphers refuses a key that cannot, as a request error;
	// without allowed_key_algorithms, xpki refuses the ML-DSA key by its usage
	encipher, err := signing.RegisterProfile(serviceCtx, &privpb.RegisterProfileRequest{
		OrgID: orgID,
		Profile: &pb.CertProfile{
			Label:       "encipher_any",
			IssuerLabel: e2eIssuerLabel,
			Expiry:      "8760h",
			Backdate:    "30m",
			Usages:      []string{"key encipherment"},
		},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = provider.DeleteProfile(ctx, org.ID.UInt64(), mustID(t, encipher.ID)) })
	refused := []struct {
		profile string
		key     any
		err     string
	}{
		{"data_encryption", ecKey, "bad_request: failed to sign certificate: public key algorithm ECDSA is not allowed by profile data_encryption"},
		{"data_encryption", mldsaKey, "bad_request: failed to sign certificate: public key algorithm ML-DSA is not allowed by profile data_encryption"},
		{"encipher_any", mldsaKey, "bad_request: failed to sign certificate: profile encipher_any: key usage not allowed for an ML-DSA key: key encipherment"},
	}
	for _, tc := range refused {
		_, err := sign(tc.profile, tc.key)
		assert.EqualError(t, err, tc.err, tc.profile)
	}

	// the ceremony between two tiers that share no key: the root of the org
	// signs the issuing CA of another org. The request, the certificate,
	// the chain and the root travel as files, and each step prints the
	// digest the people of the other tier compare.
	tenant, err := provider.RegisterOrg(ctx, &model.Org{Name: "CTL Tenant"}, owner.ID.UInt64())
	require.NoError(t, err)
	testutils.CleanupOrg(t, provider, tenant.ID.UInt64())
	tenantID := tenant.ID.String()

	// the request step, in the tenant: a key and a request, no certificate
	var pending pb.Issuer
	runJSON(&admin.IssuerRegisterCmd{
		OrgScope:     admin.OrgScope{Org: tenantID},
		Label:        "tenant-issuing",
		Type:         "Issuing",
		SubjectFlags: cliflags.SubjectFlags{CN: "CTL Tenant Issuing CA", Organization: "CTL Tenant"},
	}, &pending)
	t.Cleanup(func() { removeIssuer(tenant.ID.UInt64(), tenantID, pending.ID) })
	require.Equal(t, pb.IssuerStatus_Pending, pending.Status)
	require.Len(t, pending.CsrSha256, 64)
	dir := t.TempDir()
	requestFile := filepath.Join(dir, "tenant-issuing.csr")
	printed = run(&admin.IssuerRequestCmd{Org: tenantID, ID: pending.ID, Out: requestFile})
	assert.Regexp(t, `Request SHA-256\s+│\s+`+pending.CsrSha256, printed)
	requestPEM, err := os.ReadFile(requestFile)
	require.NoError(t, err)
	assert.Equal(t, pending.Csr, string(requestPEM))
	requestBlock, _ := pem.Decode(requestPEM)
	require.NotNil(t, requestBlock)
	assert.Equal(t, certutil.SHA256Hex(requestBlock.Bytes), pending.CsrSha256, "the digest is of the DER of the request")
	assert.EqualError(t, (&admin.IssuerRequestCmd{Org: tenantID, ID: pending.ID, Out: requestFile}).Run(cli),
		"file exists and is not replaced: "+requestFile)

	// the signing step, in the org of the root
	certFile, chainFile, rootFile := filepath.Join(dir, "tenant-issuing.pem"), filepath.Join(dir, "tenant-issuing.chain.pem"), filepath.Join(dir, "tenant-issuing.root.pem")
	signCmd := func() *admin.IssuerSignCmd {
		return &admin.IssuerSignCmd{
			Org:           orgID,
			Issuer:        root.ID,
			Profile:       e2eCAProfile,
			Request:       requestFile,
			Sha256:        pending.CsrSha256,
			Label:         "tenant issuing CA",
			Certificate:   certFile,
			Intermediates: chainFile,
			Root:          rootFile,
		}
	}
	wrong := signCmd()
	wrong.Sha256 = certutil.SHA256Hex([]byte("another request"))
	assert.EqualError(t, wrong.Run(cli),
		"bad_request: the SHA-256 of the request does not match: it is not the request the subordinate CA made")
	notCA := signCmd()
	notCA.Issuer = issuer.ID
	notCA.Profile = "server"
	assert.EqualError(t, notCA.Run(cli),
		`bad_request: failed to sign issuer certificate: profile "server" is not a CA profile`)
	// the issuing CA of the org has path length zero: it signs no CA
	var subProfile pb.CertProfile
	runJSON(&admin.ProfileRegisterCmd{
		OrgScope: admin.OrgScope{Org: orgID},
		Template: e2eCAProfile,
		Label:    "sub_ca",
		Issuer:   e2eIssuerLabel,
	}, &subProfile)
	t.Cleanup(func() { _, _ = provider.DeleteProfile(ctx, org.ID.UInt64(), mustID(t, subProfile.ID)) })
	noRoom := signCmd()
	noRoom.Issuer = issuer.ID
	noRoom.Profile = "sub_ca"
	err = noRoom.Run(cli)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "disallows a subordinate CA")
	otherOrg := signCmd()
	otherOrg.Org = tenantID
	assert.EqualError(t, otherOrg.Run(cli), "not_found: issuer not found", "the root of another org signs nothing for this one")
	_, err = os.Stat(certFile)
	require.ErrorIs(t, err, os.ErrNotExist, "a refused signing writes no file")
	// and the method that signs for a User or an API key signs no CA
	_, err = signing.SignCertificate(serviceCtx, &privpb.SignCertificateRequest{
		OrgID:       orgID,
		Profile:     e2eCAProfile,
		IssuerLabel: e2eRootLabel,
		Request:     requestPEM,
	})
	assert.EqualError(t, err, `bad_request: profile "issuing_ca" is a CA profile: the certificate of a CA is signed with SignIssuerCertificate`)

	var answer pb.IssuerCertificateResponse
	runJSON(signCmd(), &answer)
	require.NotNil(t, answer.Certificate)
	t.Cleanup(func() { _, _ = provider.DeleteCertificate(ctx, org.ID.UInt64(), mustID(t, answer.Certificate.ID)) })
	assert.Equal(t, pending.CsrSha256, answer.RequestSha256)
	assert.Equal(t, orgID, answer.Certificate.OrgID, "the certificate is a record of the org of the root")
	assert.Equal(t, e2eCAProfile, answer.Certificate.Profile)
	assert.Equal(t, "tenant issuing CA", answer.Certificate.Label)
	assert.Equal(t, root.SKID, answer.Certificate.IKID)
	assert.Equal(t, pending.SKID, answer.Certificate.SKID)
	assert.Empty(t, answer.Intermediates, "the root signed")
	assert.Equal(t, root.Certificate, answer.Root)
	for file, exp := range map[string]string{
		certFile:  answer.Certificate.Pem,
		chainFile: "",
		rootFile:  root.Certificate,
	} {
		written, err := os.ReadFile(file)
		require.NoError(t, err)
		assert.Equal(t, strings.TrimSpace(exp), strings.TrimSpace(string(written)), file)
	}
	tenantCert, err := certutil.ParseFromPEM([]byte(answer.Certificate.Pem))
	require.NoError(t, err)
	require.NoError(t, tenantCert.CheckSignatureFrom(rootCert))
	assert.True(t, tenantCert.IsCA)
	assert.True(t, tenantCert.MaxPathLenZero)
	assert.Equal(t, "CN=CTL Tenant Issuing CA,O=CTL Tenant", tenantCert.Subject.String())
	assert.False(t, tenantCert.NotAfter.After(rootCert.NotAfter), "a certificate does not outlive the issuer that signs it")
	// the org of the root lists what its root signed for another tier: the
	// issuing CA of its own org is an issuer, and no record of this list
	runJSON(&admin.CertListCmd{Org: orgID, IKID: root.SKID}, &certs)
	require.Len(t, certs.Certificates, 1)
	assert.Equal(t, answer.Certificate.ID, certs.Certificates[0].ID)
	// the signing step made no issuer and changed none
	stillPending, err := signing.GetIssuer(serviceCtx, &privpb.GetIssuerRequest{OrgID: tenantID, ID: pending.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Pending, stillPending.Status)

	// the activation step, in the tenant, with the digest the people of the
	// root read out
	activate := &admin.IssuerActivateCmd{
		Org:           tenantID,
		ID:            pending.ID,
		Certificate:   certFile,
		Intermediates: chainFile,
		Root:          rootFile,
		Sha256:        certutil.SHA256Hex([]byte("another certificate")),
	}
	assert.EqualError(t, activate.Run(cli), "the SHA-256 of the certificate does not match: the file has "+answer.Certificate.Sha256)
	activate.Sha256 = answer.Certificate.Sha256
	var activated pb.Issuer
	runJSON(activate, &activated)
	assert.Equal(t, pb.IssuerStatus_Active, activated.Status)
	assert.Equal(t, tenantID, activated.OrgID)
	assert.Equal(t, answer.Certificate.Sha256, activated.Sha256)
	assert.Equal(t, root.SKID, activated.IKID)
	assert.Empty(t, activated.ParentID, "the tiers share no row")
	assert.Empty(t, activated.Csr)
	assert.Empty(t, activated.CsrSha256)
	assert.True(t, activated.CrlSign)
	// the activated issuer signs for its org
	tenantProfile, err := signing.RegisterProfile(serviceCtx, &privpb.RegisterProfileRequest{
		OrgID:    tenantID,
		Template: "server",
		Profile:  &pb.CertProfile{IssuerLabel: "tenant-issuing"},
	})
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = provider.DeleteProfile(ctx, tenant.ID.UInt64(), mustID(t, tenantProfile.ID)) })
	const tenantCN = "www.tenant.example.com"
	tenantLeaf, err := signing.SignCertificate(serviceCtx, &privpb.SignCertificateRequest{
		OrgID:   tenantID,
		Profile: "server",
		Request: csrFor(t, tenantCN, ecKey),
		SAN:     []string{tenantCN},
	})
	require.NoError(t, err)
	t.Cleanup(func() {
		_, _ = provider.DeleteCertificate(ctx, tenant.ID.UInt64(), mustID(t, tenantLeaf.Certificate.ID))
	})
	leafCert, err := certutil.ParseFromPEM([]byte(tenantLeaf.Certificate.Pem))
	require.NoError(t, err)
	tierRoots, tierInters := x509.NewCertPool(), x509.NewCertPool()
	tierRoots.AddCert(rootCert)
	tierInters.AddCert(tenantCert)
	_, err = leafCert.Verify(x509.VerifyOptions{Roots: tierRoots, Intermediates: tierInters, DNSName: tenantCN})
	require.NoError(t, err, "the chain of the two orgs verifies")
	// an issuer that was active is never deleted
	err = (&admin.IssuerDeleteCmd{Org: tenantID, ID: pending.ID}).Run(cli)
	require.Error(t, err)
	assert.EqualError(t, err, "conflict: issuer is not pending: an issuer that was active is archived, then destroyed")

	// a request that is given up: the issuer goes with its key, and its
	// label is free again
	var givenUp pb.Issuer
	register := &admin.IssuerRegisterCmd{
		OrgScope:     admin.OrgScope{Org: tenantID},
		Label:        "given-up",
		Type:         "Issuing",
		SubjectFlags: cliflags.SubjectFlags{CN: "CTL Given Up CA"},
	}
	runJSON(register, &givenUp)
	t.Cleanup(func() { _, _ = provider.DeleteIssuer(ctx, tenant.ID.UInt64(), mustID(t, givenUp.ID)) })
	assert.EqualError(t, (&admin.IssuerDeleteCmd{Org: orgID, ID: givenUp.ID}).Run(cli),
		"not_found: issuer not found", "an issuer of another org")
	assert.Empty(t, run(&admin.IssuerDeleteCmd{Org: tenantID, ID: givenUp.ID}))
	_, err = signing.GetIssuer(serviceCtx, &privpb.GetIssuerRequest{OrgID: tenantID, ID: givenUp.ID})
	assert.EqualError(t, err, "not_found: issuer not found")
	var again pb.Issuer
	runJSON(register, &again)
	assert.NotEqual(t, givenUp.ID, again.ID)
	assert.NotEqual(t, givenUp.SKID, again.SKID, "a new key")
	assert.Empty(t, run(&admin.IssuerDeleteCmd{Org: tenantID, ID: again.ID}))
	// each deletion is recorded; the events are written behind the answer
	require.Eventually(t, func() bool {
		deleted, err := provider.ListEvents(ctx, &query.ListEventsRequest{OrgID: tenant.ID.UInt64(), Type: pb.EventType_IssuerDeleted, Limit: 10})
		return err == nil && len(deleted.Rows) == 2
	}, 5*time.Second, 50*time.Millisecond)

	// archive and destroy
	printed = run(&admin.IssuerArchiveCmd{Org: orgID, ID: issuer.ID})
	assert.Contains(t, printed, "Archived")
	printed = run(&admin.IssuerDestroyCmd{Org: orgID, ID: issuer.ID})
	assert.Contains(t, printed, "Destroyed")
	got, err := signing.GetIssuer(serviceCtx, &privpb.GetIssuerRequest{OrgID: orgID, ID: issuer.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Destroyed, got.Status)
}

// operatorServer exposes only Admin to CTL with the operator identity.
func operatorServer(t *testing.T, adm privpb.AdminServer) string {
	t.Helper()
	lis, err := net.Listen("tcp", "localhost:0")
	require.NoError(t, err)
	srv := grpc.NewServer(grpc.UnaryInterceptor(
		func(ctx context.Context, req any, info *grpc.UnaryServerInfo, handler grpc.UnaryHandler) (any, error) {
			claims := map[string]any{
				"sub":            "7",
				"email":          "operator@trustyca.io",
				authctx.ClaimOrg: e2eTokenOrg,
			}
			uid := identity.NewIdentity(e2eRole, "7", e2eTokenOrg, claims, "tok", "DPoP", identity.MethodDPoP)
			return handler(authctx.NewTrustyCtx(ctx, identity.NewRequestContext(uid, info.FullMethod)), req)
		}))
	privpb.RegisterAdminServer(srv, adm)
	go func() { _ = srv.Serve(lis) }()
	t.Cleanup(srv.Stop)
	return lis.Addr().String()
}

// newCSR returns the PEM encoding of a certificate request for a new key
func newCSR(t *testing.T, cn string) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	return csrFor(t, cn, key)
}

// csrFor returns the PEM encoding of a certificate request for the key
func csrFor(t *testing.T, cn string, key any) []byte {
	t.Helper()
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: cn},
	}, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})
}

// mustID parses an ID of the API
func mustID(t *testing.T, id string) uint64 {
	t.Helper()
	v, err := xdb.ParseID(id)
	require.NoError(t, err)
	return v.UInt64()
}
