package aia_test

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"net/http"
	"testing"
	"time"

	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/config"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	privproxypb "github.com/effective-security/trustyca/privpb/proxypb"
	"github.com/effective-security/trustyca/server/appcontainer"
	"github.com/effective-security/trustyca/server/service/aia"
	"github.com/effective-security/trustyca/server/service/backend"
	"github.com/effective-security/trustyca/server/service/shared"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
	"google.golang.org/grpc"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// e2eEnv is the CA and the AIA of the app container over the configured
// database, as the end-to-end tests of the package call them
type e2eEnv struct {
	provider db.Provider
	// ra calls the CA over gRPC as the RA, which names the org of every
	// request
	ra privpb.BackendClient
	// aiaURL is the plain HTTP listener of the AIA, which forwards OCSP to
	// the CA as the AIA identity
	aiaURL string
	http   *http.Client
	// registry is the one of the CA: an empty one is a CA that just started
	registry *core.Registry
}

// startE2E starts the CA and the AIA of the app container; they stop with
// the test
func startE2E(t *testing.T) *e2eEnv {
	t.Helper()
	closer := appcontainer.NewCloser(4)
	t.Cleanup(func() { assert.NoError(t, closer.Close(), "the container of the test does not close") })
	container, err := appcontainer.NewContainerFactory(closer).
		WithConfigurationProvider(func() (*config.Configuration, error) {
			return testutils.LoadConfig("UNIT_TEST")
		}).
		CreateContainerWithDependencies()
	require.NoError(t, err)
	env := &e2eEnv{
		aiaURL: testutils.CreateURL("http", ""),
		http:   &http.Client{Timeout: e2eHTTPTimeout},
	}
	require.NoError(t, container.Invoke(func(p db.Provider, r *core.Registry) {
		env.provider = p
		env.registry = r
	}))

	caServer, err := gserver.Start("AIATestCA", &gserver.Config{
		ListenURLs: []string{testutils.CreateURL("http", "")},
		Services:   []string{backend.ServiceName},
	}, container, map[string]gserver.ServiceFactory{
		backend.ServiceName: backend.Factory,
	})
	require.NoError(t, err)
	t.Cleanup(caServer.Close)
	backendSvc := caServer.Service(backend.ServiceName).(privpb.BackendServer)
	register := func(srv *grpc.Server) { privpb.RegisterBackendServer(srv, backendSvc) }
	env.ra = privpb.NewBackendClient(grpcConn(t, e2eRARole, register))
	aiaClient := privproxypb.NewBackendClient(grpcConn(t, e2eAIARole, register), nil)

	aiaServer, err := gserver.Start("AIATest", &gserver.Config{
		ListenURLs: []string{env.aiaURL},
		Services:   []string{aia.ServiceName},
	}, container, map[string]gserver.ServiceFactory{
		aia.ServiceName: func(server gserver.GServer) any {
			return func(cfg *config.Configuration, caDb db.CaReadonlyDb) error {
				svc, err := aia.New(cfg, caDb, shared.NewStaticBackendLocator(aiaClient))
				if err != nil {
					return err
				}
				server.AddService(svc)
				return nil
			}
		},
	})
	require.NoError(t, err)
	t.Cleanup(aiaServer.Close)
	return env
}

// newOrg registers an org with its owner; both are deleted after the test
func (e *e2eEnv) newOrg(t *testing.T, name string) *model.Org {
	t.Helper()
	ctx := context.Background()
	ownerID := e.provider.NextID()
	login := &model.Login{
		ID:         ownerID,
		ExternalID: ownerID.String(),
		Name:       name + " Owner",
		Email:      ownerID.String() + "@example.com",
		Provider:   pb.IDP_Github,
	}
	_, owner, err := e.provider.LoginUser(ctx, login)
	require.NoError(t, err)
	t.Cleanup(func() { _, _ = e.provider.DeleteUserByEmail(ctx, login.Email) })
	org, err := e.provider.RegisterOrg(ctx, &model.Org{Name: name + " Org"}, owner.ID.UInt64())
	require.NoError(t, err)
	testutils.CleanupOrg(t, e.provider, org.ID.UInt64())
	return org
}

// get returns the status and the body of a GET of a path of the AIA
func (e *e2eEnv) get(t *testing.T, path string) (int, []byte) {
	t.Helper()
	res, body := httpGet(t, e.http, e.aiaURL+path, nil)
	return res.StatusCode, body
}

// requireStatus requires a gRPC error with the code and the message
func requireStatus(t *testing.T, err error, code codes.Code, msg string, msgAndArgs ...any) {
	t.Helper()
	require.Error(t, err, msgAndArgs...)
	st, ok := status.FromError(err)
	require.True(t, ok, "not a gRPC status: %v", err)
	assert.Equal(t, code, st.Code(), msgAndArgs...)
	assert.Equal(t, msg, st.Message(), msgAndArgs...)
}

// e2eUpstreamLabel is the label of the issuing CA each org of the upstream
// test makes
const e2eUpstreamLabel = "E2E_UPSTREAM_L2"

// TestService_Upstream_EndToEnd runs the CA and the AIA over the configured
// database for orgs whose issuing CAs are signed by a tier outside the
// deployment: a root and an intermediate CA whose keys it never has. Two
// orgs activate an issuing CA under the same intermediate CA, and each gets
// a row of the CAs above it. The AIA then serves the certificate of the
// intermediate CA, and the CRL either org imports for it, at the addresses
// that name its key identifier. The CRL only moves forward, whichever org
// brings it. One org leaves, after its issuing CA is destroyed, and the
// certificate and the CRL are still served for the other. Another
// certificate for the key identifier, and the key of the upstream CA
// itself, are refused, and what was refused is rolled back.
func TestService_Upstream_EndToEnd(t *testing.T) {
	testutils.SetDataProtectionSeed(t)
	ctx := context.Background()
	env := startE2E(t)
	orgA := env.newOrg(t, "E2E Upstream A")
	orgB := env.newOrg(t, "E2E Upstream B")
	orgC := env.newOrg(t, "E2E Upstream C")
	a, b, c := orgA.ID.String(), orgB.ID.String(), orgC.ID.String()

	root := testutils.NewTestCA(t, "E2E Offline Root", nil)
	l1 := testutils.NewTestCA(t, "E2E Offline L1", root)
	l1Skid := certutil.GetSubjectKeyID(l1.Cert)
	rootSkid := certutil.GetSubjectKeyID(root.Cert)
	certPath, crlPath := "/v1/cert/"+l1Skid, "/v1/crl/"+l1Skid

	// the deployment does not know the tier yet
	code, _ := env.get(t, certPath)
	assert.Equal(t, http.StatusNotFound, code)
	code, _ = env.get(t, crlPath)
	assert.Equal(t, http.StatusNotFound, code)

	// and no org takes the key identifier of the intermediate CA first: an
	// issuer is known by the identifier of its own key, so a CA of org C
	// whose certificate claims that of another key is refused
	claimKey, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	claimDER, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "E2E Claimed Key ID"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          l1.Cert.SubjectKeyId,
	}, root.Cert, &claimKey.PublicKey, root.Key)
	require.NoError(t, err)
	claimKeyPEM, err := certutil.EncodePrivateKeyToPEM(claimKey)
	require.NoError(t, err)
	_, err = env.ra.ImportIssuer(ctx, &privpb.ImportIssuerRequest{
		OrgID:       c,
		Label:       "E2E_CLAIMED_KEY_ID",
		Type:        pb.AuthorityType_Intermediate,
		Certificate: string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: claimDER})),
		Root:        testutils.CertPEM(root.Cert),
		KeyPem:      string(claimKeyPEM),
	})
	requireStatus(t, err, codes.InvalidArgument, "failed to import issuer: the subject key identifier of the certificate is not derived from its key")
	code, _ = env.get(t, certPath)
	assert.Equal(t, http.StatusNotFound, code)

	// pending makes the key and the request of the issuing CA of an org;
	// its key is destroyed through the service after the test
	pending := func(orgID string) *pb.Issuer {
		res, err := env.ra.RegisterIssuer(ctx, &privpb.RegisterIssuerRequest{
			OrgID:       orgID,
			Label:       e2eUpstreamLabel,
			Type:        pb.AuthorityType_Issuing,
			Subject:     &pb.X509Subject{CommonName: "E2E Upstream L2 " + orgID},
			KeyProvider: core.SoftwareKeyProvider,
		})
		require.NoError(t, err)
		require.Equal(t, pb.IssuerStatus_Pending, res.Status)
		t.Cleanup(func() {
			_, _ = env.ra.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{OrgID: orgID, ID: res.ID})
			_, _ = env.ra.UpdateIssuer(ctx, &privpb.UpdateIssuerRequest{OrgID: orgID, ID: res.ID, Status: pb.IssuerStatus_Archived})
			_, _ = env.ra.UpdateIssuer(ctx, &privpb.UpdateIssuerRequest{OrgID: orgID, ID: res.ID, Status: pb.IssuerStatus_Destroyed})
			_, _ = env.provider.DeleteIssuer(ctx, mustID(t, orgID), mustID(t, res.ID))
		})
		return res
	}
	// activation is the request that installs the certificate a CA of the
	// tier signs for the request of the pending issuer
	activation := func(orgID string, issuer *pb.Issuer, signer *testutils.TestCA) *privpb.ActivateIssuerRequest {
		return &privpb.ActivateIssuerRequest{
			OrgID:         orgID,
			ID:            issuer.ID,
			Certificate:   testutils.CertPEM(signer.SignCA(t, issuer.Csr)),
			Intermediates: testutils.CertPEM(signer.Cert),
			Root:          testutils.CertPEM(root.Cert),
		}
	}
	// upstream returns the rows an org has of its upstream CAs by key
	// identifier, and removes what is left of them after the test
	upstream := func(orgID string) map[string]*pb.Issuer {
		list, err := env.ra.ListIssuers(ctx, &privpb.ListIssuersRequest{OrgID: orgID, Status: pb.IssuerStatus_External})
		require.NoError(t, err)
		res := map[string]*pb.Issuer{}
		for _, row := range list.Issuers {
			res[row.SKID] = row
			t.Cleanup(func() { _, _ = env.provider.DeleteIssuer(ctx, mustID(t, orgID), mustID(t, row.ID)) })
		}
		return res
	}

	l2A, err := env.ra.ActivateIssuer(ctx, activation(a, pending(a), l1))
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Active, l2A.Status)
	assert.Equal(t, l1Skid, l2A.IKID)
	l2B, err := env.ra.ActivateIssuer(ctx, activation(b, pending(b), l1))
	require.NoError(t, err)

	// each org has a row of the intermediate CA and of the root: its own
	upA, upB := upstream(a), upstream(b)
	require.Len(t, upA, 2)
	require.Len(t, upB, 2)
	l1A, l1B := upA[l1Skid], upB[l1Skid]
	require.NotNil(t, l1A)
	require.NotNil(t, l1B)
	require.NotNil(t, upA[rootSkid])
	assert.NotEqual(t, l1A.ID, l1B.ID)
	assert.Equal(t, a, l1A.OrgID)
	assert.Equal(t, pb.IssuerStatus_External, l1A.Status)
	assert.Equal(t, pb.AuthorityType_Intermediate, l1A.Type)
	assert.Equal(t, pb.AuthorityType_Root, upA[rootSkid].Type)
	assert.Equal(t, "upstream-"+l1Skid[:16], l1A.Label)
	assert.Empty(t, l1A.KeyProvider)
	assert.Equal(t, rootSkid, l1A.IKID)
	assert.Equal(t, core.UpstreamCrlRenewal, l1A.Config.CrlRenewal)
	assert.Equal(t, l1A.Sha256, l1B.Sha256)
	got, err := env.ra.GetIssuer(ctx, &privpb.GetIssuerRequest{OrgID: b, IKID: l1Skid})
	require.NoError(t, err)
	assert.Equal(t, l1B.ID, got.ID)
	assert.Empty(t, upstream(c), "an org that is not under the tier has none")

	// the AIA serves the certificates of the tier
	code, body := env.get(t, certPath)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, l1.Cert.Raw, body)
	code, body = env.get(t, "/v1/cert/"+rootSkid)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, root.Cert.Raw, body)

	// the deployment has no key of the tier: it answers no OCSP request
	// for the certificates the intermediate CA signed
	l2Cert, err := certutil.ParseFromPEM([]byte(l2A.Certificate))
	require.NoError(t, err)
	ocspReq, err := ocsp.CreateRequest(l2Cert, l1.Cert, nil)
	require.NoError(t, err)
	ocspRes, ocspBody := httpPost(t, env.http, env.aiaURL+pb.PathForOCSP, "application/ocsp-request", ocspReq)
	assert.Equal(t, http.StatusNotFound, ocspRes.StatusCode)
	assert.Equal(t, ocsp.UnauthorizedErrorResponse, ocspBody)

	// an upstream CA signs nothing here, and its CRL is not published
	_, err = env.ra.PublishCrls(ctx, &privpb.PublishCrlsRequest{OrgID: a, IKID: l1Skid})
	requireStatus(t, err, codes.FailedPrecondition, "issuer is external: the tier that has its key signs its CRL, which is imported")
	published, err := env.ra.PublishCrls(ctx, &privpb.PublishCrlsRequest{OrgID: b})
	require.NoError(t, err)
	require.Len(t, published.Crls, 1, "the issuing CA of the org only")
	assert.Equal(t, l2B.SKID, published.Crls[0].IKID)

	// the tier revokes the issuing CA of org B, and org A brings the CRL
	l2BSerial, ok := new(big.Int).SetString(l2B.SerialNumber, 10)
	require.True(t, ok)
	crl3 := l1.SignCRL(t, 3, l2BSerial)
	_, err = env.ra.ImportCrl(ctx, &privpb.ImportCrlRequest{OrgID: c, Crl: crl3})
	requireStatus(t, err, codes.NotFound, "no upstream CA of the org signed the CRL")
	_, err = env.ra.ImportCrl(ctx, &privpb.ImportCrlRequest{OrgID: a, Crl: root.SignCRL(t, 1) + crl3})
	requireStatus(t, err, codes.InvalidArgument, "invalid CRL: the PEM has more than one block: a CRL is imported alone")
	imported, err := env.ra.ImportCrl(ctx, &privpb.ImportCrlRequest{OrgID: a, Crl: crl3})
	require.NoError(t, err)
	assert.Equal(t, "3", imported.Crl.Number)
	assert.Equal(t, l1Skid, imported.Crl.IKID)
	assert.Equal(t, l1A.ID, imported.Crl.IssuerID)
	assert.Equal(t, a, imported.Crl.OrgID)

	// the AIA serves it at the CRL address of the certificates of the
	// intermediate CA, for every org under it
	code, body = env.get(t, crlPath)
	require.Equal(t, http.StatusOK, code)
	served, err := x509.ParseRevocationList(body)
	require.NoError(t, err)
	require.NoError(t, served.CheckSignatureFrom(l1.Cert))
	assert.EqualValues(t, 3, served.Number.Int64())
	require.Len(t, served.RevokedCertificateEntries, 1)
	assert.Equal(t, l2BSerial, served.RevokedCertificateEntries[0].SerialNumber)

	// org A brought the CRL that revokes the issuing CA of org B, which is
	// told so by the time the import answers
	revocations := func(orgID string) model.EventSlice {
		list, err := env.provider.ListEvents(ctx, &query.ListEventsRequest{
			OrgID: mustID(t, orgID),
			Type:  pb.EventType_CertificateRevoked,
			Limit: xdb.DefaultPageSize,
		})
		require.NoError(t, err)
		return list.Rows
	}
	told := revocations(b)
	require.Len(t, told, 1)
	assert.Contains(t, told[0].Description.String(), `issuer "`+e2eUpstreamLabel+`" is still Active, and CRL 3 of "`+l1.Cert.Subject.String()+`" revokes its certificate`)
	assert.Empty(t, revocations(a), "its own issuing CA is not revoked")
	got, err = env.ra.GetIssuer(ctx, &privpb.GetIssuerRequest{OrgID: b, ID: l2B.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Active, got.Status)
	for _, row := range []*pb.Issuer{l1A, l1B} {
		got, err := env.ra.GetIssuer(ctx, &privpb.GetIssuerRequest{OrgID: row.OrgID, ID: row.ID})
		require.NoError(t, err)
		assert.Equal(t, "3", got.CrlNumber, "every org's row records the number")
	}
	read, err := env.ra.GetCRL(ctx, &privpb.GetCrlRequest{OrgID: b, IKID: l1Skid})
	require.NoError(t, err)
	assert.Equal(t, "3", read.Crl.Number)
	assert.Equal(t, b, read.Crl.OrgID)
	assert.Equal(t, l1B.ID, read.Crl.IssuerID, "each org reads the CRL of its own upstream CA")
	_, err = env.ra.GetCRL(ctx, &privpb.GetCrlRequest{OrgID: c, IKID: l1Skid})
	requireStatus(t, err, codes.NotFound, "CRL not found")

	// the other org brings the next one; the CRL only moves forward
	crl4 := l1.SignCRL(t, 4, l2BSerial)
	imported, err = env.ra.ImportCrl(ctx, &privpb.ImportCrlRequest{OrgID: b, Crl: crl4})
	require.NoError(t, err)
	assert.Equal(t, "4", imported.Crl.Number)
	assert.Equal(t, l1B.ID, imported.Crl.IssuerID)
	_, err = env.ra.ImportCrl(ctx, &privpb.ImportCrlRequest{OrgID: a, Crl: crl3})
	requireStatus(t, err, codes.FailedPrecondition, "the CRL is not newer than the stored one: its number 3 is not greater than 4")
	_, err = env.ra.ImportCrl(ctx, &privpb.ImportCrlRequest{OrgID: b, Crl: crl4})
	requireStatus(t, err, codes.FailedPrecondition, "the CRL is not newer than the stored one: its number 4 is not greater than 4")
	code, body = env.get(t, crlPath)
	require.Equal(t, http.StatusOK, code)
	served, err = x509.ParseRevocationList(body)
	require.NoError(t, err)
	assert.EqualValues(t, 4, served.Number.Int64())

	// the CRL of the root, which lists the intermediate CAs
	_, err = env.ra.ImportCrl(ctx, &privpb.ImportCrlRequest{OrgID: b, Crl: root.SignCRL(t, 1)})
	require.NoError(t, err)
	code, body = env.get(t, "/v1/crl/"+rootSkid)
	require.Equal(t, http.StatusOK, code)
	served, err = x509.ParseRevocationList(body)
	require.NoError(t, err)
	require.NoError(t, served.CheckSignatureFrom(root.Cert))

	// the summary of the org counts its upstream CAs and their CRLs: the
	// issuing CA published one, the two upstream CAs have an imported one
	summary, err := env.ra.GetSummary(ctx, &privpb.GetSummaryRequest{OrgID: b})
	require.NoError(t, err)
	external := uint32(0)
	for _, count := range summary.Issuers {
		if count.Status == pb.IssuerStatus_External {
			external = count.Count
		}
	}
	assert.EqualValues(t, 2, external)
	assert.EqualValues(t, 3, summary.Crls.Issuers)
	assert.EqualValues(t, 0, summary.Crls.Missing)
	assert.EqualValues(t, 0, summary.Crls.Overdue)

	// one certificate for a key identifier: an issuing CA under another
	// certificate of the intermediate CA is refused, and stays pending
	pendingC := pending(c)
	_, err = env.ra.ActivateIssuer(ctx, activation(c, pendingC, l1.Renew(t)))
	requireStatus(t, err, codes.AlreadyExists, "another certificate is registered for the key of a CA above the issuer: the deployment serves one certificate for a key and for a key identifier")
	got, err = env.ra.GetIssuer(ctx, &privpb.GetIssuerRequest{OrgID: c, ID: pendingC.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Pending, got.Status, "the activation is rolled back")
	assert.NotEmpty(t, got.Csr)
	assert.Empty(t, upstream(c))

	// the key of an upstream CA is not brought into the deployment
	l1Key, err := certutil.EncodePrivateKeyToPEM(l1.Key)
	require.NoError(t, err)
	importL1 := &privpb.ImportIssuerRequest{
		OrgID:       c,
		Label:       "E2E_UPSTREAM_L1",
		Type:        pb.AuthorityType_Intermediate,
		Certificate: testutils.CertPEM(l1.Cert),
		Root:        testutils.CertPEM(root.Cert),
		KeyPem:      string(l1Key),
	}
	_, err = env.ra.ImportIssuer(ctx, importL1)
	requireStatus(t, err, codes.AlreadyExists, "issuer key is registered as an upstream CA: the deployment imports its CRL and cannot also publish it")
	_, err = env.ra.GetIssuer(ctx, &privpb.GetIssuerRequest{OrgID: c, IKID: l1Skid})
	requireStatus(t, err, codes.NotFound, "issuer not found")

	// org A leaves the tier: its rows stay while its issuing CA answers
	// for certificates, the root while the intermediate CA is under it
	_, err = env.ra.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{OrgID: a, ID: l1A.ID})
	requireStatus(t, err, codes.FailedPrecondition, "an issuer of the org is under the upstream CA: it is removed after them")
	_, err = env.ra.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{OrgID: b, ID: l1A.ID})
	requireStatus(t, err, codes.NotFound, "issuer not found", "the row of another org")
	_, err = env.ra.UpdateIssuer(ctx, &privpb.UpdateIssuerRequest{OrgID: a, ID: l2A.ID, Status: pb.IssuerStatus_Archived})
	require.NoError(t, err)
	_, err = env.ra.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{OrgID: a, ID: l1A.ID})
	requireStatus(t, err, codes.FailedPrecondition, "an issuer of the org is under the upstream CA: it is removed after them")
	_, err = env.ra.UpdateIssuer(ctx, &privpb.UpdateIssuerRequest{OrgID: a, ID: l2A.ID, Status: pb.IssuerStatus_Destroyed})
	require.NoError(t, err)
	_, err = env.ra.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{OrgID: a, ID: upA[rootSkid].ID})
	requireStatus(t, err, codes.FailedPrecondition, "an issuer of the org is under the upstream CA: it is removed after them")
	_, err = env.ra.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{OrgID: a, ID: l1A.ID})
	require.NoError(t, err)
	_, err = env.ra.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{OrgID: a, ID: upA[rootSkid].ID})
	require.NoError(t, err)
	assert.Empty(t, upstream(a))

	// the certificate and the CRL are still served, for org B
	code, body = env.get(t, certPath)
	require.Equal(t, http.StatusOK, code)
	assert.Equal(t, l1.Cert.Raw, body)
	code, body = env.get(t, crlPath)
	require.Equal(t, http.StatusOK, code)
	served, err = x509.ParseRevocationList(body)
	require.NoError(t, err)
	assert.EqualValues(t, 4, served.Number.Int64())
	code, _ = env.get(t, "/v1/crl/"+rootSkid)
	assert.Equal(t, http.StatusOK, code)
	read, err = env.ra.GetCRL(ctx, &privpb.GetCrlRequest{OrgID: b, IKID: l1Skid})
	require.NoError(t, err)
	assert.Equal(t, "4", read.Crl.Number)
	assert.Equal(t, l1B.ID, read.Crl.IssuerID)
	_, err = env.ra.GetCRL(ctx, &privpb.GetCrlRequest{OrgID: a, IKID: l1Skid})
	requireStatus(t, err, codes.NotFound, "CRL not found", "the org is no longer under the CA")
	_, err = env.ra.ImportCrl(ctx, &privpb.ImportCrlRequest{OrgID: a, Crl: l1.SignCRL(t, 5)})
	requireStatus(t, err, codes.NotFound, "no upstream CA of the org signed the CRL")
	// the CRL also lists the certificate org C got for its request
	revokedC := activation(c, pendingC, l1)
	revokedCert, err := certutil.ParseFromPEM([]byte(revokedC.Certificate))
	require.NoError(t, err)
	crl5 := l1.SignCRL(t, 5, l2BSerial, revokedCert.SerialNumber)
	imported, err = env.ra.ImportCrl(ctx, &privpb.ImportCrlRequest{OrgID: b, Crl: crl5})
	require.NoError(t, err)
	assert.Equal(t, "5", imported.Crl.Number)
	_, err = env.ra.ActivateIssuer(ctx, revokedC)
	require.Equal(t, codes.FailedPrecondition, status.Code(err))
	assert.ErrorContains(t, err, "the certificate of the issuer is revoked: CRL 5 of \""+l1.Cert.Subject.String()+"\" lists")
	got, err = env.ra.GetIssuer(ctx, &privpb.GetIssuerRequest{OrgID: c, ID: pendingC.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Pending, got.Status)
	assert.Empty(t, upstream(c))

	// the import told org B, and the task has nothing to repeat; it reports
	// what an import did not, here since the record of the report is gone
	require.Len(t, revocations(b), 3, "one for each CRL")
	reporter := core.NewRevocationReporter(env.provider, "e2e")
	_, err = reporter.ReportAll(ctx)
	require.NoError(t, err)
	require.Len(t, revocations(b), 3)
	_, err = env.provider.ExecContext(ctx, "DELETE FROM trustyca.revocation_report WHERE issuer_id = $1", mustID(t, l2B.ID))
	require.NoError(t, err)
	_, err = env.provider.ExecContext(ctx, "UPDATE trustyca.last_crl SET reported_number = 0 WHERE ikid = $1", l1Skid)
	require.NoError(t, err)
	_, err = reporter.ReportAll(ctx)
	require.NoError(t, err)
	require.Len(t, revocations(b), 4)

	// the last org leaves: nothing is served for the tier any more
	_, err = env.ra.UpdateIssuer(ctx, &privpb.UpdateIssuerRequest{OrgID: b, ID: l2B.ID, Status: pb.IssuerStatus_Archived})
	require.NoError(t, err)
	_, err = env.ra.UpdateIssuer(ctx, &privpb.UpdateIssuerRequest{OrgID: b, ID: l2B.ID, Status: pb.IssuerStatus_Destroyed})
	require.NoError(t, err)
	_, err = env.ra.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{OrgID: b, ID: l1B.ID})
	require.NoError(t, err)
	_, err = env.ra.DeleteIssuer(ctx, &privpb.DeleteIssuerRequest{OrgID: b, ID: upB[rootSkid].ID})
	require.NoError(t, err)
	code, _ = env.get(t, certPath)
	assert.Equal(t, http.StatusNotFound, code)
	code, _ = env.get(t, crlPath)
	assert.Equal(t, http.StatusNotFound, code)
	code, _ = env.get(t, "/v1/crl/"+rootSkid)
	assert.Equal(t, http.StatusNotFound, code)

	// nor is its key taken now: the deployment would publish a first CRL,
	// with nothing revoked, where it served the fifth
	_, err = env.ra.ImportIssuer(ctx, importL1)
	requireStatus(t, err, codes.AlreadyExists, "issuer key is the one of a former upstream CA: the deployment cannot continue the CRL it imported for it")
	code, _ = env.get(t, crlPath)
	assert.Equal(t, http.StatusNotFound, code)
	code, _ = env.get(t, certPath)
	assert.Equal(t, http.StatusNotFound, code)

	// org C comes under the tier: an older CRL of the intermediate CA is
	// still refused, though none is served, and the last one is taken
	_, err = env.ra.ActivateIssuer(ctx, activation(c, pendingC, l1))
	require.NoError(t, err)
	require.Len(t, upstream(c), 2)
	last, err := core.ParseCrl(crl5)
	require.NoError(t, err)
	staleMsg := "the CRL is not newer than the last one imported for the CA: number 5, issued " + last.ThisUpdate.UTC().Format(time.RFC3339)
	_, err = env.ra.ImportCrl(ctx, &privpb.ImportCrlRequest{OrgID: c, Crl: crl4})
	requireStatus(t, err, codes.FailedPrecondition, staleMsg)
	// nor another list with the number and the time of the last one: it is
	// signed by the CA too, and does not have the revocation
	_, err = env.ra.ImportCrl(ctx, &privpb.ImportCrlRequest{OrgID: c, Crl: l1.SignCRLAt(t, 5, last.ThisUpdate)})
	requireStatus(t, err, codes.FailedPrecondition, staleMsg)
	code, _ = env.get(t, crlPath)
	assert.Equal(t, http.StatusNotFound, code)
	imported, err = env.ra.ImportCrl(ctx, &privpb.ImportCrlRequest{OrgID: c, Crl: crl5})
	require.NoError(t, err)
	assert.Equal(t, "5", imported.Crl.Number)
	assert.Equal(t, c, imported.Crl.OrgID)
	code, body = env.get(t, crlPath)
	require.Equal(t, http.StatusOK, code)
	served, err = x509.ParseRevocationList(body)
	require.NoError(t, err)
	assert.EqualValues(t, 5, served.Number.Int64())
	require.Len(t, served.RevokedCertificateEntries, 2)
}
