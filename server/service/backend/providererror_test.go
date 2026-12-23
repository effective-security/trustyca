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
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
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

// failingKMS is a KMS that stops to answer when failed is set
type failingKMS struct {
	cryptoprov.Provider
	failed atomic.Bool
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

// TestService_ProviderErrors covers a key provider that fails: its answer is
// not the request's fault, and is not shown to the caller
func TestService_ProviderErrors(t *testing.T) {
	t.Parallel()
	ctrl := gomock.NewController(t)
	tca := newTestCA(t, ctrl)
	tca.addProfile(testOrgID(), xdb.ID(0), rootProfileDef(ceremonyRootProfile))
	kms := &failingKMS{Provider: inmemcrypto.NewProvider()}
	kp, err := core.NewKeyProvider("kms", "", kms, nil, nil)
	require.NoError(t, err)
	dp, err := dataprotection.NewSymmetric([]byte(testDPSeed))
	require.NoError(t, err)
	tca.keys, err = core.NewKeys([]*core.KeyProvider{kp}, dp)
	require.NoError(t, err)
	tca.registry = core.NewRegistry(tca.cadb, tca.keys, core.Options{})
	tca.software = kp
	svc := tca.service()
	ctx := testCtx("42", testOrgID().String())

	root := tca.newRoot(t, testOrgID(), xdb.ID(0), "KMS_ROOT")
	tca.addProfile(testOrgID(), xdb.ID(0), peerProfileDef("kms-peer", "KMS_ROOT", "1h"))
	pending := tca.newPending(t, testOrgID(), xdb.ID(0), "KMS_PENDING")
	_, csrPEM := newCSR(t, "leaf.example.com")
	storeCertificate(tca)
	sign := &privpb.SignCertificateRequest{Profile: "kms-peer", Request: csrPEM}
	_, err = svc.SignCertificate(ctx, sign)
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
