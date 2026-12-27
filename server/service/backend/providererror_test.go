package backend

import (
	"context"
	"crypto"
	"io"
	"sync/atomic"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/crypto/ocsp"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// providerMarker is in the answers of the failing KMS
const providerMarker = "arn:aws:iam::123456789012:user/internal"

// kmsRefusal is the answer of AWS to an access key that was deleted. Its text
// has a word of the errors a request causes ("invalid").
type kmsRefusal struct{}

func (*kmsRefusal) Error() string {
	return "UnrecognizedClientException: " + providerMarker + ": The security token included in the request is invalid."
}

func (*kmsRefusal) ErrorCode() string { return "UnrecognizedClientException" }

// failingKMS is a KMS that counts the keys it makes and the signatures its
// keys give, and stops to answer when failed is set
type failingKMS struct {
	cryptoprov.Provider
	failed atomic.Bool
	// made counts the keys the KMS made
	made atomic.Int32
	// signs counts the signatures of its keys
	signs atomic.Int32
}

func (p *failingKMS) Manufacturer() string          { return "failing" }
func (p *failingKMS) Type() cryptoprov.ProviderType { return cryptoprov.ProviderTypeAWS }

func (p *failingKMS) check() error {
	if p.failed.Load() {
		return errors.WithStack(&kmsRefusal{})
	}
	return nil
}

// failingSigner is a key of the KMS
type failingSigner struct {
	crypto.Signer
	kms *failingKMS
}

func (s *failingSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	if err := s.kms.check(); err != nil {
		return nil, err
	}
	s.kms.signs.Add(1)
	return s.Signer.Sign(r, digest, opts)
}

func (p *failingKMS) key(key crypto.PrivateKey, err error) (crypto.PrivateKey, error) {
	if err != nil {
		return nil, err
	}
	return &failingSigner{Signer: key.(crypto.Signer), kms: p}, nil
}

func (p *failingKMS) GenerateKey(ctx context.Context, req *cryptoprov.GenerateKeyRequest) (crypto.PrivateKey, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	p.made.Add(1)
	return p.key(p.Provider.GenerateKey(ctx, req))
}

func (p *failingKMS) GetKey(ctx context.Context, keyID string) (crypto.PrivateKey, error) {
	if err := p.check(); err != nil {
		return nil, err
	}
	return p.key(p.Provider.GetKey(ctx, keyID))
}

func (p *failingKMS) IdentifyKey(ctx context.Context, key crypto.PrivateKey) (string, string, error) {
	return p.Provider.IdentifyKey(ctx, key.(*failingSigner).Signer)
}

func (p *failingKMS) ExportKey(_ context.Context, keyID string) (string, []byte, error) {
	return p.uri(keyID), nil, nil
}

func (p *failingKMS) uri(keyID string) string {
	return "pkcs11:manufacturer=" + p.Manufacturer() + ";model=" + p.Model() + ";serial=1;type=private;id=" + keyID
}

// newKMSCA returns the CA of the tests with the KMS as its only key provider
func newKMSCA(t *testing.T) (*testCA, *failingKMS) {
	t.Helper()
	tca := newTestCA(t, gomock.NewController(t))
	kms := &failingKMS{Provider: inmemcrypto.NewProvider()}
	kp, err := core.NewKeyProvider("kms", "", kms, nil, nil)
	require.NoError(t, err)
	dp, err := dataprotection.NewSymmetric([]byte(testDPSeed))
	require.NoError(t, err)
	tca.keys, err = core.NewKeys([]*core.KeyProvider{kp}, dp)
	require.NoError(t, err)
	tca.registry = NewTestRegistry(t, tca.cadb, tca.keys, core.Options{})
	tca.software = kp
	return tca, kms
}

// TestService_ProviderErrors_OCSP covers a key provider that fails when the
// OCSP responder of an issuer gets its certificate: the caller does not get
// the answer, so the log has it. It is not parallel: the log formatter is
// process-wide.
func TestService_ProviderErrors_OCSP(t *testing.T) {
	capture := &logCapture{}
	prev := xlog.GetFormatter()
	xlog.SetFormatter(xlog.NewStringFormatter(capture))
	t.Cleanup(func() { xlog.SetFormatter(prev) })

	tca, kms := newKMSCA(t)
	tca.addProfile(testOrgID(), xdb.ID(0), ocspProfileDef(testOCSPProfile))
	root := tca.newRoot(t, testOrgID(), xdb.ID(0), "KMS_ROOT")
	tca.addProfile(testOrgID(), xdb.ID(0), caProfileDef("kms-ca", "KMS_ROOT"))
	issuer := tca.newChild(t, root, "kms-ca", testOrgID(), xdb.ID(0), "KMS_OCSP", pb.AuthorityType_Issuing, &pb.IssuerConfig{
		AllowedProfiles:      []string{testOCSPProfile},
		DelegatedOcspProfile: testOCSPProfile,
		OcspExpiry:           "1h",
	})
	tca.addProfile(testOrgID(), xdb.ID(0), peerProfileDef("kms-peer", "KMS_OCSP", "1h"))
	res, err := tca.registry.Resolve(tca.ctx, &core.ResolveRequest{OrgID: testOrgID(), Profile: "kms-peer"})
	require.NoError(t, err)
	_, csrPEM := newCSR(t, "leaf.example.com")
	leaf, _, err := res.Issuer.Sign(t.Context(), csr.SignRequest{Request: string(csrPEM), Profile: res.ProfileName})
	require.NoError(t, err)
	issuerCert, err := certutil.ParseFromPEM([]byte(issuer.Pem))
	require.NoError(t, err)
	der, err := ocsp.CreateRequest(leaf, issuerCert, nil)
	require.NoError(t, err)
	serial := leaf.SerialNumber.String()
	tca.cadb.EXPECT().GetCertificateByIssuerSerial(gomock.Any(), issuer.Skid, serial).
		Return(&model.Certificate{ID: xdb.NewID(6), Status: pb.CertificateStatus_Active}, nil)

	kms.failed.Store(true)
	_, err = tca.service().SignOCSP(serviceCtx("trustyca-aia"), &pb.OCSPRequest{Der: der})
	assert.Equal(t, codes.Internal, status.Code(err), "%v", err)
	assert.Equal(t, "unable to sign OCSP", status.Convert(err).Message())
	logs := capture.String()
	assert.Contains(t, logs, "reason=sign_ocsp")
	assert.Contains(t, logs, serial)
	assert.Contains(t, logs, providerMarker)
}

// TestService_ProviderErrors_Load covers a key provider of an org that does
// not load: the text of its error is no status of the caller
func TestService_ProviderErrors_Load(t *testing.T) {
	t.Parallel()
	svc := &Service{}
	for _, text := range []string{"invalid endpoint", "not found", "request timeout", (&kmsRefusal{}).Error()} {
		cause := errors.New(text)
		err := svc.orgProviderError(t.Context(), cause)
		assert.Equal(t, codes.Internal, status.Code(err), text)
		assert.Equal(t, "unable to use key provider", status.Convert(err).Message())
		err = svc.keyProviderError(t.Context(), cause, "kms", pb.AuthorityType_Root)
		assert.Equal(t, codes.Internal, status.Code(err), text)
		assert.Equal(t, "unable to select key provider", status.Convert(err).Message())
	}
}

// TestService_ProviderErrors covers a key provider that fails: its answer is
// not the request's fault, and is not shown to the caller
func TestService_ProviderErrors(t *testing.T) {
	t.Parallel()
	tca, kms := newKMSCA(t)
	tca.addProfile(testOrgID(), xdb.ID(0), rootProfileDef(ceremonyRootProfile))
	svc := tca.service()
	ctx := testCtx("42", testOrgID().String())

	root := tca.newRoot(t, testOrgID(), xdb.ID(0), "KMS_ROOT")
	tca.addProfile(testOrgID(), xdb.ID(0), peerProfileDef("kms-peer", "KMS_ROOT", "1h"))
	pending := tca.newPending(t, testOrgID(), xdb.ID(0), "KMS_PENDING")
	_, csrPEM := newCSR(t, "leaf.example.com")
	storeCertificate(tca)
	sign := &privpb.SignCertificateRequest{Profile: "kms-peer", Request: csrPEM}
	_, err := svc.SignCertificate(ctx, sign)
	require.NoError(t, err)

	imported := &privpb.ImportIssuerRequest{
		Label:       "BYO",
		Type:        pb.AuthorityType_Root,
		Certificate: testutils.CertPEM(testutils.NewTestCA(t, "BYO Root", nil).Cert),
		KeyURI:      kms.uri("x"),
	}
	register := rootKey("NEW_ROOT")
	register.KeyProvider = "kms"
	kms.failed.Store(true)
	for name, call := range map[string]func() error{
		"import": func() error {
			_, err := svc.ImportIssuer(ctx, imported)
			return err
		},
		"import, a named provider": func() error {
			named := &privpb.ImportIssuerRequest{
				Label:       imported.Label,
				Type:        imported.Type,
				Certificate: imported.Certificate,
				KeyURI:      imported.KeyURI,
				KeyProvider: "kms",
			}
			_, err := svc.ImportIssuer(ctx, named)
			return err
		},
		"import, a ceremony": func() error {
			_, err := svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{IssuerImport: imported})
			return err
		},
		"activate": func() error {
			_, err := svc.ActivateIssuer(ctx, &privpb.ActivateIssuerRequest{
				ID:          pending.ID.String(),
				Certificate: root.Pem,
			})
			return err
		},
		"register": func() error {
			_, err := svc.RegisterIssuer(ctx, register)
			return err
		},
		"sign": func() error {
			_, err := svc.SignCertificate(ctx, sign)
			return err
		},
	} {
		err := call()
		require.Error(t, err, name)
		assert.Equal(t, codes.Internal, status.Code(err), "%s: %v", name, err)
		assert.NotContains(t, status.Convert(err).Message(), providerMarker, name)
	}

	// what the caller can fix is still said
	kms.failed.Store(false)
	_, err = svc.ImportIssuer(ctx, imported)
	assert.Equal(t, codes.InvalidArgument, status.Code(err))
	assert.ErrorContains(t, err, "key not found in the scope of the issuer")
}
