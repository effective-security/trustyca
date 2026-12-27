package backend_test

import (
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"io"
	"strings"
	"sync/atomic"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/service/backend"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

const (
	// signedRootLabel is the root of the org of the test, and the profiles
	// are the ones it signs with: end-entity certificates with the names of
	// the request, with its names but not its subject, and subordinate CAs
	signedRootLabel   = "SIGNED_ROOT"
	signedPeerProfile = "signed_peer"
	signedNoSubject   = "signed_nosubject"
	signedCAProfile   = "signed_ca"
	// signingKMSName is the key provider of the test
	signingKMSName = "kms"
	// failedSign starts the refusal of a request of a certificate, and
	// failedIssuerSign the one of the request of a subordinate CA
	failedSign       = "failed to sign certificate: "
	failedIssuerSign = "failed to sign issuer certificate: "
	// noSubject is the refusal of a certificate without a subject
	noSubject = "invalid subject: required: a certificate without a subject, with its names in the SAN only, is not supported"
	// requestPEMType is the PEM type of a certificate request
	requestPEMType = "CERTIFICATE REQUEST"
	// signedRows bounds the rows of the org of the test in one list
	signedRows = 100
)

// signingKMS is a KMS that counts the signatures of its keys: an issuer
// keeps the URI of its key, and gets the key from the KMS to sign
type signingKMS struct {
	cryptoprov.Provider
	// signs counts the signatures of its keys
	signs atomic.Int32
}

func (p *signingKMS) Manufacturer() string          { return "signing" }
func (p *signingKMS) Type() cryptoprov.ProviderType { return cryptoprov.ProviderTypeAWS }

// countedSigner is a key of the KMS
type countedSigner struct {
	crypto.Signer
	kms *signingKMS
}

func (s *countedSigner) Sign(r io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.kms.signs.Add(1)
	return s.Signer.Sign(r, digest, opts)
}

func (p *signingKMS) key(key crypto.PrivateKey, err error) (crypto.PrivateKey, error) {
	if err != nil {
		return nil, err
	}
	return &countedSigner{Signer: key.(crypto.Signer), kms: p}, nil
}

func (p *signingKMS) GenerateKey(ctx context.Context, req *cryptoprov.GenerateKeyRequest) (crypto.PrivateKey, error) {
	return p.key(p.Provider.GenerateKey(ctx, req))
}

func (p *signingKMS) GetKey(ctx context.Context, keyID string) (crypto.PrivateKey, error) {
	return p.key(p.Provider.GetKey(ctx, keyID))
}

func (p *signingKMS) IdentifyKey(ctx context.Context, key crypto.PrivateKey) (string, string, error) {
	return p.Provider.IdentifyKey(ctx, key.(*countedSigner).Signer)
}

func (p *signingKMS) ExportKey(_ context.Context, keyID string) (string, []byte, error) {
	return "pkcs11:manufacturer=" + p.Manufacturer() + ";model=" + p.Model() + ";serial=1;type=private;id=" + keyID, nil, nil
}

// requestOf returns the PEM of a certificate request of a new key
func requestOf(t *testing.T, tmpl *x509.CertificateRequest) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: requestPEMType, Bytes: der})
}

// TestService_SignCheck_EndToEnd signs certificates over the configured
// database, which is the one that refuses a row, with an issuer whose key
// counts its signatures: a request whose certificate the database does not
// store is refused before the issuer signs, as an invalid argument that
// names the column, and no certificate and no event are stored; the longest
// and the escaped values a row holds are signed once and stored as they were
// given. The same holds for the certificate of a subordinate CA, as a direct
// call and as a ceremony.
func TestService_SignCheck_EndToEnd(t *testing.T) {
	e := newOrgProvidersEnv(t)
	kms := &signingKMS{Provider: inmemcrypto.NewProvider()}
	kp, err := ca.NewKeyProvider(signingKMSName, "", kms, nil, nil)
	require.NoError(t, err)
	keys, err := ca.NewKeys([]*ca.KeyProvider{kp}, e.dp)
	require.NoError(t, err)
	svc := backend.New(e.provider, e.provider, e.authorizer, ca.NewRegistry(e.provider, keys, ca.Options{}))
	o := e.org(t, svc, "Signed Rows")
	certificates := func() []*model.Certificate {
		res, err := e.provider.ListCertificates(context.Background(), &query.ListCertificatesRequest{
			OrgID: o.id.UInt64(),
			Limit: signedRows,
		})
		require.NoError(t, err)
		return res.Rows
	}
	issued := func() int {
		res, err := e.provider.ListEvents(context.Background(), &query.ListEventsRequest{
			OrgID: o.id.UInt64(),
			Type:  pb.EventType_CertificateIssued,
			Limit: signedRows,
		})
		require.NoError(t, err)
		return len(res.Rows)
	}
	// registered before the first request of the test: the certificates of
	// the org of the test, and a ceremony, which only a failure of the test
	// stores, have no other removal
	t.Cleanup(func() {
		ctx := context.Background()
		for _, m := range certificates() {
			_, err := e.provider.DeleteCertificate(ctx, o.id.UInt64(), m.ID.UInt64())
			assert.NoError(t, err, "the certificates of the test are removed")
		}
		_, err := e.provider.ExecContext(ctx, deleteOrgCeremonies, o.id.UInt64())
		assert.NoError(t, err, "the ceremonies of the test are removed")
	})

	root, err := svc.RegisterIssuer(o.ctx, rootRequest(signedRootLabel, ""))
	require.NoError(t, err)
	noSubjectFields := &pb.CSRAllowedFields{
		Dns: true,
	}
	for _, def := range []*pb.CertProfile{
		{
			Label:       signedPeerProfile,
			IssuerLabel: signedRootLabel,
			Expiry:      "1h",
			Backdate:    "30m",
			Usages:      []string{"signing", "server auth"},
		},
		{
			Label:         signedNoSubject,
			IssuerLabel:   signedRootLabel,
			Expiry:        "1h",
			Backdate:      "30m",
			Usages:        []string{"signing", "server auth"},
			AllowedFields: noSubjectFields,
		},
		{
			Label:       signedCAProfile,
			IssuerLabel: signedRootLabel,
			Expiry:      "4000h",
			Backdate:    "30m",
			Usages:      []string{"cert sign", "crl sign"},
			CAConstraint: &pb.CAConstraint{
				IsCA:       true,
				MaxPathLen: 0,
			},
		},
	} {
		_, err = svc.RegisterProfile(o.ctx, &privpb.RegisterProfileRequest{Profile: def})
		require.NoError(t, err)
	}
	longest := model.MaxLenForName - len("CN=")
	named := func(cn string) *x509.CertificateRequest {
		return &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}
	}

	t.Run("certificate", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			request *x509.CertificateRequest
			change  func(req *privpb.SignCertificateRequest)
			// err is the refusal; empty when the certificate is stored
			err string
		}{
			{
				name:    "longest subject",
				request: named(strings.Repeat("a", longest)),
				change:  func(req *privpb.SignCertificateRequest) { req.Label = strings.Repeat("l", model.MaxLenForName) },
			},
			{
				name:    "metadata that an encoding escapes",
				request: named("escaped.example.com"),
				change: func(req *privpb.SignCertificateRequest) {
					req.Metadata = map[string]string{
						"escaped": "a \"quoted\" \\u0000 value\n",
						"ünïcode": "日本語",
					}
				},
			},
			{
				name:    "no subject, names in the SAN only",
				request: &x509.CertificateRequest{DNSNames: []string{"san.example.com"}},
				change:  func(*privpb.SignCertificateRequest) {},
				err:     noSubject,
			},
			{
				name: "subject that the profile does not take from the request",
				request: &x509.CertificateRequest{
					Subject:  pkix.Name{CommonName: "dropped.example.com"},
					DNSNames: []string{"dropped.example.com"},
				},
				change: func(req *privpb.SignCertificateRequest) { req.Profile = signedNoSubject },
				err:    noSubject,
			},
			{
				name:    "subject that is too long",
				request: named(strings.Repeat("a", longest+1)),
				change:  func(*privpb.SignCertificateRequest) {},
				err:     "invalid subject length: 261",
			},
			{
				name:    "subject of the caller that is too long",
				request: named("caller.example.com"),
				change: func(req *privpb.SignCertificateRequest) {
					req.Subject = &pb.X509Subject{CommonName: strings.Repeat("a", longest+1)}
				},
				err: "invalid subject length: 261",
			},
			{
				name:    "subject with a NUL character",
				request: named("nul\x00.example.com"),
				change:  func(*privpb.SignCertificateRequest) {},
				err:     "invalid subject" + notText,
			},
			{
				name:    "label with a NUL character",
				request: named("label.example.com"),
				change:  func(req *privpb.SignCertificateRequest) { req.Label = "edge\x00" },
				err:     "invalid label" + notText,
			},
			{
				name:    "label that is not UTF-8",
				request: named("label.example.com"),
				change:  func(req *privpb.SignCertificateRequest) { req.Label = "edge\xff" },
				err:     "invalid label" + notText,
			},
			{
				name:    "metadata value with a NUL character",
				request: named("metadata.example.com"),
				change: func(req *privpb.SignCertificateRequest) {
					req.Metadata = map[string]string{
						"requester": "c\x00i",
					}
				},
				err: "invalid metadata" + notText,
			},
			{
				name:    "metadata name with a NUL character",
				request: named("metadata.example.com"),
				change: func(req *privpb.SignCertificateRequest) {
					req.Metadata = map[string]string{
						"reques\x00ter": "ci",
					}
				},
				err: "invalid metadata" + notText,
			},
			{
				name:    "metadata that is not UTF-8",
				request: named("metadata.example.com"),
				change: func(req *privpb.SignCertificateRequest) {
					req.Metadata = map[string]string{
						"requester": "c\xffi",
					}
				},
				err: "invalid metadata" + notText,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := &privpb.SignCertificateRequest{
					Profile: signedPeerProfile,
					Request: requestOf(t, tc.request),
				}
				tc.change(req)
				signs, rows, events := kms.signs.Load(), len(certificates()), issued()

				res, err := svc.SignCertificate(o.ctx, req)
				if tc.err != "" {
					requireStatus(t, err, codes.InvalidArgument, failedSign+tc.err)
					assert.Equal(t, signs, kms.signs.Load(), "the issuer signs nothing")
					assert.Len(t, certificates(), rows, "no certificate is stored")
					assert.Equal(t, events, issued(), "no issue event is stored")
					return
				}
				require.NoError(t, err)
				assert.Equal(t, signs+1, kms.signs.Load(), "the issuer signs once")
				assert.Len(t, certificates(), rows+1)
				assert.Equal(t, events+1, issued())
				got, err := e.provider.GetCertificateBySha256(o.ctx, res.Certificate.Sha256)
				require.NoError(t, err)
				assert.Equal(t, "CN="+tc.request.Subject.CommonName, got.Subject)
				assert.Equal(t, root.SKID, got.Ikid)
				assert.Equal(t, req.Label, got.Label)
				if len(req.Metadata) > 0 {
					assert.Equal(t, req.Metadata, map[string]string(got.Metadata))
				}
				assert.Equal(t, got.Pb().Pem, res.Certificate.Pem)
			})
		}
	})

	t.Run("issuer certificate", func(t *testing.T) {
		for _, tc := range []struct {
			name    string
			request *x509.CertificateRequest
			label   string
			// err is the refusal; empty when the certificate is stored
			err string
		}{
			{
				name:    "longest subject",
				request: named(strings.Repeat("b", longest)),
				label:   "tier",
			},
			{
				name:    "subject that is too long",
				request: named(strings.Repeat("b", longest+1)),
				err:     "invalid subject length: 261",
			},
			{
				name:    "subject with a NUL character",
				request: named("Tier\x00CA"),
				err:     "invalid subject" + notText,
			},
			{
				name:    "label with a NUL character",
				request: named("Tier CA"),
				label:   "tier\x00",
				err:     "invalid label" + notText,
			},
		} {
			t.Run(tc.name, func(t *testing.T) {
				req := &privpb.SignIssuerCertificateRequest{
					IssuerID: root.ID,
					Profile:  signedCAProfile,
					Request:  string(requestOf(t, tc.request)),
					Label:    tc.label,
				}
				signs, rows, events := kms.signs.Load(), len(certificates()), issued()

				res, err := svc.SignIssuerCertificate(o.ctx, req)
				if tc.err != "" {
					requireStatus(t, err, codes.InvalidArgument, failedIssuerSign+tc.err)
					_, err = svc.CreateCeremony(o.ctx, &privpb.CreateCeremonyRequest{IssuerCertificate: req})
					requireStatus(t, err, codes.InvalidArgument, failedIssuerSign+tc.err, "the ceremony of the request")
					assert.Equal(t, signs, kms.signs.Load(), "the issuer signs nothing")
					assert.Len(t, certificates(), rows, "no certificate is stored")
					assert.Equal(t, events, issued(), "no issue event is stored")
					return
				}
				require.NoError(t, err)
				assert.Equal(t, signs+1, kms.signs.Load(), "the issuer signs once")
				assert.Len(t, certificates(), rows+1)
				assert.Equal(t, events+1, issued())
				got, err := e.provider.GetCertificateBySha256(o.ctx, res.Certificate.Sha256)
				require.NoError(t, err)
				assert.Equal(t, "CN="+tc.request.Subject.CommonName, got.Subject)
				assert.Equal(t, tc.label, got.Label)
			})
		}
		list, err := svc.ListCeremonies(o.ctx, &privpb.ListCeremoniesRequest{})
		require.NoError(t, err)
		assert.Empty(t, list.Ceremonies, "no ceremony is stored")
	})
}
