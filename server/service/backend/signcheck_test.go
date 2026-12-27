package backend

import (
	"context"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"fmt"
	"slices"
	"strings"
	"sync"
	"testing"
	"time"
	"unicode/utf8"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/metrics"
	"github.com/effective-security/porto/xhttp/identity"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/authctx"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/metricskey"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// Labels of the CA of the checks of a signing: a root with its key in a KMS
// that counts its signatures, which signs end-entity certificates with the
// profiles signedPeer (the names of the request) and signedNoSubject (the
// names of the request without its subject), and subordinate CAs with
// signedCA and signedCANoSubject
const (
	signedRoot        = "SIGN_ROOT"
	signedPeer        = "sign-peer"
	signedNoSubject   = "sign-nosubject"
	signedCA          = "sign-ca"
	signedCANoSubject = "sign-ca-nosubject"
	// failedSign starts the refusal of a request of a certificate, and
	// failedIssuerSign the one of the request of a subordinate CA
	failedSign       = "bad_request: failed to sign certificate: "
	failedIssuerSign = "bad_request: failed to sign issuer certificate: "
	// noSubject is the refusal of a certificate without a subject
	noSubject = "invalid subject: required: a certificate without a subject, with its names in the SAN only, is not supported"
	// longestRefusal bounds the text of a refusal, which does not repeat a
	// value of the request
	longestRefusal = 200
	// noValidity is the refusal of a certificate whose validity is empty
	noValidity = "invalid validity period"
	// failedSignInternal and failedIssuerSignInternal are the answers to a
	// signing that fails for what is not the request's
	failedSignInternal       = "unexpected: failed to sign certificate"
	failedIssuerSignInternal = "unexpected: failed to sign issuer certificate"
)

// issuedStore holds the certificates and the events the mock DB takes, and
// refuses what the DB refuses
type issuedStore struct {
	mu     sync.Mutex
	nextID uint64
	rows   []*model.Certificate
	events []*model.Event
}

// validIssuance refuses the certificate and the event the DB refuses before
// and when it stores them (pgsql.Provider.RegisterCertificate): a revoked
// certificate, a row or an event that is not valid for its model, and
// metadata with a NUL character, which a jsonb column does not hold whatever
// the validation says. It returns the row with the status the DB gives it.
func validIssuance(m *model.Certificate, evt *model.Event) (*model.Certificate, error) {
	im := *m
	switch im.Status {
	case pb.CertificateStatus_Unknown:
		im.Status = pb.CertificateStatus_Active
	case pb.CertificateStatus_Revoked:
		return nil, errors.New("invalid status: cannot register a revoked certificate")
	}
	err := xdb.Validate(&im)
	if err != nil {
		return nil, errors.WithStack(err)
	}
	if evt != nil {
		err = xdb.Validate(evt)
		if err != nil {
			return nil, errors.WithStack(err)
		}
	}
	for k, v := range im.Metadata {
		if strings.ContainsRune(k, 0) || strings.ContainsRune(v, 0) {
			return nil, errors.New("pq: unsupported Unicode escape sequence")
		}
	}
	return &im, nil
}

// register stores a certificate with its event, as the DB does
func (s *issuedStore) register(_ context.Context, m *model.Certificate, evt *model.Event) (*model.Certificate, error) {
	row, err := validIssuance(m, evt)
	if err != nil {
		return nil, err
	}
	s.mu.Lock()
	defer s.mu.Unlock()
	s.nextID++
	row.ID = xdb.NewID(s.nextID)
	s.rows = append(s.rows, row)
	s.events = append(s.events, evt)
	res := *row
	return &res, nil
}

// count returns the number of certificates stored, each with its event
func (s *issuedStore) count() int {
	s.mu.Lock()
	defer s.mu.Unlock()
	return len(s.rows)
}

// last returns the last certificate stored and its event
func (s *issuedStore) last() (*model.Certificate, *model.Event) {
	s.mu.Lock()
	defer s.mu.Unlock()
	n := len(s.rows) - 1
	return s.rows[n], s.events[n]
}

// signCheck is the CA of the checks of a signing
type signCheck struct {
	*testCA
	kms    *failingKMS
	svc    *Service
	tx     *countedTx
	stored *issuedStore
	// root signs: its key is in the KMS
	root *model.Issuer
}

// csrAllowed are the fields a profile takes from a request
func csrAllowed(subject bool) *pb.CSRAllowedFields {
	return &pb.CSRAllowedFields{
		Subject: subject,
		Dns:     true,
		Ip:      true,
		Email:   true,
		Uri:     true,
	}
}

// newSignCheck returns the CA of the checks of a signing, whose DB stores the
// certificates it does not refuse
func newSignCheck(t *testing.T) *signCheck {
	t.Helper()
	tca, kms := newKMSCA(t)
	root := tca.newRoot(t, testOrgID(), xdb.ID(0), signedRoot)
	tca.addProfile(testOrgID(), xdb.ID(0), peerProfileDef(signedPeer, signedRoot, "1h"))
	noSubject := peerProfileDef(signedNoSubject, signedRoot, "1h")
	noSubject.AllowedFields = csrAllowed(false)
	tca.addProfile(testOrgID(), xdb.ID(0), noSubject)
	tca.addProfile(testOrgID(), xdb.ID(0), caProfileDef(signedCA, signedRoot))
	caNoSubject := caProfileDef(signedCANoSubject, signedRoot)
	caNoSubject.AllowedFields = csrAllowed(false)
	tca.addProfile(testOrgID(), xdb.ID(0), caNoSubject)

	stored := &issuedStore{nextID: 8000}
	tca.cadb.EXPECT().RegisterCertificate(gomock.Any(), gomock.Any(), gomock.Not(gomock.Nil())).DoAndReturn(stored.register).AnyTimes()
	// a service caller names the org
	tca.orgsdb.EXPECT().GetOrg(gomock.Any(), uint64(1)).Return(testOrg, nil).AnyTimes()
	tx := &countedTx{CaDb: tca.cadb}
	return &signCheck{
		testCA: tca,
		kms:    kms,
		svc:    New(tx, tca.orgsdb, newFakeAuthorizer(), tca.registry),
		tx:     tx,
		stored: stored,
		root:   root,
	}
}

// requestFor returns the PEM of a certificate request of a new key
func requestFor(t testing.TB, tmpl *x509.CertificateRequest) []byte {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, tmpl, key)
	require.NoError(t, err)
	return pem.EncodeToMemory(&pem.Block{Type: csrPEMType, Bytes: der})
}

// named is the template of a request with a common name
func named(cn string) *x509.CertificateRequest {
	return &x509.CertificateRequest{Subject: pkix.Name{CommonName: cn}}
}

// assertRefused checks the refusal of a request that the client can change:
// an invalid argument, which does not repeat a value of the request that is
// long or does not print
func assertRefused(t *testing.T, err error, exp string, msgAndArgs ...any) {
	t.Helper()
	assert.EqualError(t, err, exp, msgAndArgs...)
	assert.Equal(t, codes.InvalidArgument, status.Code(err), msgAndArgs...)
	assert.LessOrEqual(t, len(exp), longestRefusal, "the refusal repeats no long value")
	assert.True(t, utf8.ValidString(exp))
	assert.NotContains(t, exp, "\x00")
}

// TestService_SignCheck_BeforeSignature refuses every request of a
// certificate whose row the DB does not store before the issuer signs: the
// key of the issuer gives no signature, no key is made, and no certificate
// and no event are stored. The row is the one of the certificate the issuer
// would sign, with the subject the profile leaves it: the check is on the
// certificate and not on the request. The callers are the ones of
// SignCertificate: a member, an API key, and the RA with the org it names.
func TestService_SignCheck_BeforeSignature(t *testing.T) {
	t.Parallel()

	longest := model.MaxLenForName - len("CN=")
	// a second the profile allows a validity to start in, and the validity
	// of a request that starts and ends at the tenths of a second after it
	start := time.Now().UTC().Truncate(time.Second)
	validity := func(from, to int) func(req *privpb.SignCertificateRequest) {
		const tenth = time.Second / 10
		return func(req *privpb.SignCertificateRequest) {
			req.NotBefore = start.Add(time.Duration(from) * tenth).Format(time.RFC3339Nano)
			req.NotAfter = start.Add(time.Duration(to) * tenth).Format(time.RFC3339Nano)
		}
	}
	callers := []struct {
		name string
		ctx  func() context.Context
		org  string
	}{
		{
			name: "member",
			ctx:  func() context.Context { return testCtx(orgAdminUser, "1") },
		},
		{
			name: "API key",
			ctx:  func() context.Context { return apiKeyCtx("1", "") },
		},
		{
			name: "RA",
			ctx:  func() context.Context { return serviceCtx("trustyca-ra") },
			org:  "1",
		},
	}

	for _, tc := range []struct {
		name string
		// request is the template of the certificate request; nil is one with
		// a common name
		request *x509.CertificateRequest
		change  func(req *privpb.SignCertificateRequest)
		// err is the refusal; empty when the certificate is signed and stored
		err string
		// subject of the certificate that is stored
		subject string
		// seconds is the validity of the certificate that is stored, from
		// start, when the request asks for one
		seconds int
	}{
		{
			name:    "valid",
			request: named("peer.example.com"),
			change: func(req *privpb.SignCertificateRequest) {
				req.SAN = []string{"peer.example.com"}
				req.Label = "edge"
				req.Metadata = map[string]string{"requester": "ci"}
			},
			subject: "CN=peer.example.com",
		},
		// the subject of the certificate
		{
			name:    "no subject, names in the SAN only",
			request: &x509.CertificateRequest{DNSNames: []string{"san.example.com"}},
			change:  func(*privpb.SignCertificateRequest) {},
			err:     failedSign + noSubject,
		},
		{
			name:    "subject that the profile does not take from the request",
			request: named("dropped.example.com"),
			change: func(req *privpb.SignCertificateRequest) {
				req.Profile = signedNoSubject
				req.SAN = []string{"dropped.example.com"}
			},
			err: failedSign + noSubject,
		},
		{
			name:    "subject that is too long",
			request: named(strings.Repeat("a", longest+1)),
			change:  func(*privpb.SignCertificateRequest) {},
			err:     failedSign + "invalid subject length: 261",
		},
		{
			name:    "subject of the caller that is too long",
			request: named("peer.example.com"),
			change: func(req *privpb.SignCertificateRequest) {
				req.Subject = &pb.X509Subject{CommonName: strings.Repeat("a", longest+1)}
			},
			err: failedSign + "invalid subject length: 261",
		},
		{
			name:    "longest subject",
			request: named(strings.Repeat("a", longest)),
			change:  func(*privpb.SignCertificateRequest) {},
			subject: "CN=" + strings.Repeat("a", longest),
		},
		{
			name:    "subject with a NUL character",
			request: named("peer\x00.example.com"),
			change:  func(*privpb.SignCertificateRequest) {},
			err:     failedSign + "invalid subject" + notText,
		},
		{
			name:    "subject of the caller with a NUL character",
			request: named("peer.example.com"),
			change: func(req *privpb.SignCertificateRequest) {
				req.Subject = &pb.X509Subject{CommonName: "peer\x00.example.com"}
			},
			err: failedSign + "invalid subject" + notText,
		},
		// the label and the metadata of the request
		{
			name:   "label with a NUL character",
			change: func(req *privpb.SignCertificateRequest) { req.Label = "edge\x00" },
			err:    failedSign + "invalid label" + notText,
		},
		{
			name:   "label that is not UTF-8",
			change: func(req *privpb.SignCertificateRequest) { req.Label = "edge\xff" },
			err:    failedSign + "invalid label" + notText,
		},
		{
			name: "metadata value with a NUL character",
			change: func(req *privpb.SignCertificateRequest) {
				req.Metadata = map[string]string{"requester": "c\x00i"}
			},
			err: failedSign + "invalid metadata" + notText,
		},
		{
			name: "metadata name with a NUL character",
			change: func(req *privpb.SignCertificateRequest) {
				req.Metadata = map[string]string{"reques\x00ter": "ci"}
			},
			err: failedSign + "invalid metadata" + notText,
		},
		{
			name: "metadata that is not UTF-8",
			change: func(req *privpb.SignCertificateRequest) {
				req.Metadata = map[string]string{"requester": "c\xffi"}
			},
			err: failedSign + "invalid metadata" + notText,
		},
		// the validity of the request: a certificate keeps its seconds
		{
			name:   "validity that ends in the second it starts in",
			change: validity(1, 9),
			err:    failedSign + noValidity,
		},
		{
			name:    "validity that ends in the second after the one it starts in",
			change:  validity(9, 11),
			subject: "CN=peer.example.com",
			seconds: 1,
		},
	} {
		for _, caller := range callers {
			t.Run(caller.name+": "+tc.name, func(t *testing.T) {
				t.Parallel()
				c := newSignCheck(t)
				tmpl := tc.request
				if tmpl == nil {
					tmpl = named("peer.example.com")
				}
				req := &privpb.SignCertificateRequest{
					OrgID:   caller.org,
					Profile: signedPeer,
					Request: requestFor(t, tmpl),
				}
				tc.change(req)
				ctx := caller.ctx()
				made, signs := c.kms.made.Load(), c.kms.signs.Load()

				if tc.err == "" {
					res, err := c.svc.SignCertificate(ctx, req)
					require.NoError(t, err)
					assert.Equal(t, tc.subject, res.Certificate.Subject)
					assert.Equal(t, signs+1, c.kms.signs.Load(), "the issuer signs once")
					assert.Equal(t, made, c.kms.made.Load(), "no key is made")
					require.Equal(t, 1, c.stored.count())
					row, evt := c.stored.last()
					assert.Equal(t, tc.subject, row.Subject)
					assert.Equal(t, res.Certificate.Sha256, row.Sha256)
					assert.Equal(t, pb.EventType_CertificateIssued, evt.Type)
					if tc.seconds > 0 {
						assert.WithinDuration(t, start, row.NotBefore.UTC(), 0)
						assert.WithinDuration(t, start.Add(time.Duration(tc.seconds)*time.Second), row.NotAfter.UTC(), 0)
					}
					return
				}

				_, err := c.svc.SignCertificate(ctx, req)
				assertRefused(t, err, tc.err)
				assert.Equal(t, signs, c.kms.signs.Load(), "the issuer signs nothing")
				assert.Equal(t, made, c.kms.made.Load(), "no key is made")
				assert.Zero(t, c.stored.count(), "no certificate and no event are stored")
				assert.Zero(t, c.tx.count.Load(), "no transaction starts")
			})
		}
	}
}

// TestService_SignCheck_IssuerCertificate refuses the request of a
// subordinate CA whose certificate the DB does not store before the signing
// issuer signs, for a direct call and for the ceremony of the request: no
// transaction starts, the key of the issuer gives no signature and nothing is
// stored
func TestService_SignCheck_IssuerCertificate(t *testing.T) {
	t.Parallel()

	longest := model.MaxLenForName - len("CN=")
	for _, tc := range []struct {
		name    string
		request *x509.CertificateRequest
		change  func(req *privpb.SignIssuerCertificateRequest)
		// err is the refusal; empty when the certificate is signed and stored
		err string
	}{
		{
			name:    "valid",
			request: named("Tier CA"),
			change:  func(req *privpb.SignIssuerCertificateRequest) { req.Label = "tier" },
		},
		{
			name:    "subject that the profile does not take from the request",
			request: named("Tier CA"),
			change:  func(req *privpb.SignIssuerCertificateRequest) { req.Profile = signedCANoSubject },
			err:     failedIssuerSign + noSubject,
		},
		{
			name:    "subject that is too long",
			request: named(strings.Repeat("a", longest+1)),
			change:  func(*privpb.SignIssuerCertificateRequest) {},
			err:     failedIssuerSign + "invalid subject length: 261",
		},
		{
			name:    "longest subject",
			request: named(strings.Repeat("a", longest)),
			change:  func(*privpb.SignIssuerCertificateRequest) {},
		},
		{
			name:    "subject with a NUL character",
			request: named("Tier\x00CA"),
			change:  func(*privpb.SignIssuerCertificateRequest) {},
			err:     failedIssuerSign + "invalid subject" + notText,
		},
		{
			name:    "label with a NUL character",
			request: named("Tier CA"),
			change:  func(req *privpb.SignIssuerCertificateRequest) { req.Label = "tier\x00" },
			err:     failedIssuerSign + "invalid label" + notText,
		},
		{
			name:    "label that is not UTF-8",
			request: named("Tier CA"),
			change:  func(req *privpb.SignIssuerCertificateRequest) { req.Label = "tier\xff" },
			err:     failedIssuerSign + "invalid label" + notText,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newSignCheck(t)
			ctx := testCtx(orgAdminUser, "1")
			req := &privpb.SignIssuerCertificateRequest{
				IssuerID: c.root.ID.String(),
				Profile:  signedCA,
				Request:  string(requestFor(t, tc.request)),
			}
			tc.change(req)
			made, signs := c.kms.made.Load(), c.kms.signs.Load()

			if tc.err == "" {
				res, err := c.svc.SignIssuerCertificate(ctx, req)
				require.NoError(t, err)
				assert.Equal(t, signs+1, c.kms.signs.Load(), "the issuer signs once")
				assert.Equal(t, made, c.kms.made.Load(), "no key is made")
				require.Equal(t, 1, c.stored.count())
				row, evt := c.stored.last()
				assert.Equal(t, res.Certificate.Sha256, row.Sha256)
				assert.Equal(t, "CN="+tc.request.Subject.CommonName, row.Subject)
				assert.Equal(t, pb.EventType_CertificateIssued, evt.Type)
				assert.Equal(t, int32(1), c.tx.count.Load(), "in one transaction")
				return
			}

			_, err := c.svc.SignIssuerCertificate(ctx, req)
			assertRefused(t, err, tc.err)
			_, err = c.svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{IssuerCertificate: req})
			assertRefused(t, err, tc.err, "the ceremony of the request")
			assert.Equal(t, signs, c.kms.signs.Load(), "the issuer signs nothing")
			assert.Equal(t, made, c.kms.made.Load(), "no key is made")
			assert.Zero(t, c.stored.count(), "no certificate and no event are stored")
			assert.Zero(t, c.tx.count.Load(), "no transaction starts")
			assert.Zero(t, c.ceremonies.count(), "no ceremony is stored")
		})
	}
}

// TestService_SignCheck_ExecuteCeremony executes the ceremony of a signing
// step whose CA profile changed since the ceremony was created, and takes the
// subject of the request no longer: the check of the request runs again, with
// the checks of the direct call and before the inputs of the ceremony are
// compared, and refuses it with the answer of the direct call before the
// signing issuer signs. The ceremony is not failed by it: a ceremony whose
// request the row refuses is not created, so it is not one that signs at its
// execution and fails then.
func TestService_SignCheck_ExecuteCeremony(t *testing.T) {
	t.Parallel()
	c := newSignCheck(t)
	ctx := testCtx(orgAdminUser, "1")
	req := &privpb.SignIssuerCertificateRequest{
		IssuerID: c.root.ID.String(),
		Profile:  signedCA,
		Request:  string(requestFor(t, named("Tier CA"))),
	}
	cer, err := c.svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{IssuerCertificate: req})
	require.NoError(t, err)
	state := c.ceremonies.row(cer.ID).Status

	changed := caProfileDef(signedCA, signedRoot)
	changed.AllowedFields = csrAllowed(false)
	c.addProfile(testOrgID(), xdb.ID(0), changed)
	c.registry.InvalidateProfile(testOrgID(), xdb.ID(0), signedCA)
	made, signs, txs := c.kms.made.Load(), c.kms.signs.Load(), c.tx.count.Load()
	_, err = c.svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: cer.ID})
	assertRefused(t, err, failedIssuerSign+noSubject)
	assert.Equal(t, signs, c.kms.signs.Load(), "the issuer signs nothing")
	assert.Equal(t, made, c.kms.made.Load(), "no key is made")
	assert.Equal(t, txs, c.tx.count.Load(), "no transaction starts")
	assert.Zero(t, c.stored.count(), "no certificate and no event are stored")
	assert.Equal(t, state, c.ceremonies.row(cer.ID).Status, "the ceremony is as it was")
	assert.NotEqual(t, pb.CeremonyStatus_Failed, state)
}

// TestService_SignCheck_Record signs a certificate and compares its record
// with the certificate: the check before the signature changes neither. The
// row has the values of the signed certificate, the request and the issuer.
func TestService_SignCheck_Record(t *testing.T) {
	t.Parallel()
	c := newSignCheck(t)
	ctx := testCtx(orgAdminUser, "1")
	metadata := map[string]string{"requester": "ci"}
	res, err := c.svc.SignCertificate(ctx, &privpb.SignCertificateRequest{
		ProjectID: testProject.ID.String(),
		Profile:   signedPeer,
		Request: requestFor(t, &x509.CertificateRequest{
			Subject: pkix.Name{
				CommonName:   "record.example.com",
				Organization: []string{"Example"},
				Country:      []string{"US"},
			},
			DNSNames:       []string{"csr.example.com"},
			EmailAddresses: []string{"csr@example.com"},
		}),
		SAN:      []string{"record.example.com", "10.1.2.3", "spiffe://example.com/record", "admin@example.com"},
		Label:    "record",
		Metadata: metadata,
	})
	require.NoError(t, err)
	require.Equal(t, 1, c.stored.count())
	row, evt := c.stored.last()
	crt, err := certutil.ParseFromPEM([]byte(row.Pem))
	require.NoError(t, err)
	issuer, err := certutil.ParseFromPEM([]byte(c.root.Pem))
	require.NoError(t, err)
	require.NoError(t, crt.CheckSignatureFrom(issuer))

	// the certificate: the subject and the names of the request, and the
	// extensions of the profile and of the issuer
	assert.Equal(t, "CN=record.example.com,O=Example,C=US", crt.Subject.String())
	assert.Equal(t, []string{"record.example.com"}, crt.DNSNames)
	assert.Equal(t, []string{"admin@example.com"}, crt.EmailAddresses)
	require.Len(t, crt.IPAddresses, 1)
	assert.Equal(t, "10.1.2.3", crt.IPAddresses[0].String())
	require.Len(t, crt.URIs, 1)
	assert.Equal(t, "spiffe://example.com/record", crt.URIs[0].String())
	assert.False(t, crt.IsCA)
	assert.True(t, crt.BasicConstraintsValid)
	assert.Equal(t, x509.KeyUsageDigitalSignature, crt.KeyUsage)
	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth, x509.ExtKeyUsageClientAuth}, crt.ExtKeyUsage)
	ids := make([]string, len(crt.Extensions))
	for i, ext := range crt.Extensions {
		ids[i] = ext.Id.String()
	}
	assert.Equal(t, []string{"2.5.29.15", "2.5.29.37", "2.5.29.19", "2.5.29.14", "2.5.29.35", "2.5.29.17"}, ids)

	// the row: the values of the certificate, of the request and of the issuer
	assert.Equal(t, &model.Certificate{
		ID:           row.ID,
		OrgID:        xdb.NewID(1),
		ProjectID:    xdb.NewID(testProject.ID.UInt64()),
		Skid:         certutil.GetSubjectKeyID(crt),
		Ikid:         c.root.Skid,
		SerialNumber: crt.SerialNumber.String(),
		NotBefore:    xdb.UTC(crt.NotBefore),
		NotAfter:     xdb.UTC(crt.NotAfter),
		Subject:      "CN=record.example.com,O=Example,C=US",
		Issuer:       "CN=" + signedRoot + " Root",
		Sha256:       certutil.SHA256Hex(crt.Raw),
		Profile:      signedPeer,
		Label:        "record",
		Metadata:     metadata,
		Pem:          string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: crt.Raw})),
		IssuersPem:   strings.TrimSpace(c.root.Pem),
		Status:       pb.CertificateStatus_Active,
		CreatedAt:    row.CreatedAt,
	}, row)
	assert.Len(t, row.Skid, 40)
	assert.Equal(t, row.Pb(), res.Certificate, "the answer is the row, with the ID the DB gave it")
	assert.Equal(t, pb.EventType_CertificateIssued, evt.Type)
	assert.Equal(t, "Certificate issued", evt.Title)
	assert.Equal(t, `certificate "CN=record.example.com,O=Example,C=US" issued by "SIGN_ROOT" with profile "sign-peer"`, evt.Description.String())
	assert.Equal(t, uint64(1), evt.OrgID.UInt64())
	assert.Equal(t, testProject.ID.UInt64(), evt.ProjectID.UInt64())
	assert.True(t, evt.ReferenceID.IsZero(), "the DB references the certificate")
}

// TestService_SignCheck_HotPath signs certificates one after another: each
// costs one signature of the key of the issuer, and no key is made for the
// check that comes before it
func TestService_SignCheck_HotPath(t *testing.T) {
	t.Parallel()
	c := newSignCheck(t)
	ctx := testCtx(orgAdminUser, "1")
	req := &privpb.SignCertificateRequest{
		Profile: signedPeer,
		Request: requestFor(t, named("hot.example.com")),
		SAN:     []string{"hot.example.com"},
	}
	// the first request loads the issuer
	_, err := c.svc.SignCertificate(ctx, req)
	require.NoError(t, err)
	made, signs := c.kms.made.Load(), c.kms.signs.Load()

	const requests = 16
	for range requests {
		_, err := c.svc.SignCertificate(ctx, req)
		require.NoError(t, err)
	}
	assert.Equal(t, signs+requests, c.kms.signs.Load(), "one signature a certificate")
	assert.Equal(t, made, c.kms.made.Load(), "no key is made")
	assert.Equal(t, requests+1, c.stored.count())
	assert.Zero(t, c.tx.count.Load(), "the certificate and its event are one call of the DB")
}

// emailCtx returns the request context of testCtx for a caller with the
// email
func emailCtx(userID, orgID, email string) context.Context {
	claims := map[string]any{
		"sub":            userID,
		"email":          email,
		"name":           "Caller",
		authctx.ClaimOrg: orgID,
	}
	uid := identity.NewIdentity("user", userID, orgID, claims, "tok", "Bearer", identity.MethodJWT)
	return authctx.NewTrustyCtx(context.Background(), identity.NewRequestContext(uid, "/test"))
}

// TestService_SignCheck_Event refuses the request of a caller whose issue
// event the DB does not record, before the issuer signs: the email of the
// caller is a column of the event, and one that is longer than the column
// fails the insert of the certificate with it. It is not the request that is
// refused, so the answer is not an invalid argument.
func TestService_SignCheck_Event(t *testing.T) {
	t.Parallel()
	const domain = "@example.com"
	longest := strings.Repeat("e", xdb.MaxLenForEmail-len(domain)) + domain

	for _, tc := range []struct {
		name  string
		email string
		// refused is true when the event of the caller is not recorded
		refused bool
	}{
		{
			name:  "longest email",
			email: longest,
		},
		{
			name:    "email that is too long",
			email:   "e" + longest,
			refused: true,
		},
		{
			name:    "email with a NUL character",
			email:   "caller\x00" + domain,
			refused: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newSignCheck(t)
			ctx := emailCtx(orgAdminUser, "1", tc.email)
			req := &privpb.SignCertificateRequest{
				Profile: signedPeer,
				Request: requestFor(t, named("peer.example.com")),
			}
			caReq := &privpb.SignIssuerCertificateRequest{
				IssuerID: c.root.ID.String(),
				Profile:  signedCA,
				Request:  string(requestFor(t, named("Tier CA"))),
			}
			made, signs := c.kms.made.Load(), c.kms.signs.Load()

			if !tc.refused {
				_, err := c.svc.SignCertificate(ctx, req)
				require.NoError(t, err)
				_, err = c.svc.SignIssuerCertificate(ctx, caReq)
				require.NoError(t, err)
				assert.Equal(t, signs+2, c.kms.signs.Load(), "the issuer signs each")
				require.Equal(t, 2, c.stored.count())
				_, evt := c.stored.last()
				assert.Equal(t, tc.email, evt.Email.String())
				return
			}

			_, err := c.svc.SignCertificate(ctx, req)
			assert.EqualError(t, err, failedSignInternal)
			assert.Equal(t, codes.Internal, status.Code(err))
			_, err = c.svc.SignIssuerCertificate(ctx, caReq)
			assert.EqualError(t, err, failedIssuerSignInternal)
			assert.Equal(t, codes.Internal, status.Code(err))
			assert.Equal(t, signs, c.kms.signs.Load(), "the issuer signs nothing")
			assert.Equal(t, made, c.kms.made.Load(), "no key is made")
			assert.Zero(t, c.stored.count(), "no certificate and no event are stored")
			assert.Zero(t, c.tx.count.Load(), "no transaction starts")
		})
	}
}

// Intervals of the sink of the metrics of a test: long enough to keep the
// counters of a run
const (
	metricsInterval = time.Hour
	metricsRetain   = 24 * time.Hour
)

// countedMetrics installs a sink that keeps what the service counts, for
// the time of the test, and returns it. A metric of the service goes to the
// one instance of the process, which the metrics package neither gives back
// nor takes a recorder in the place of: a test that counts is therefore not
// parallel, so no other test of the package runs with its sink, and its
// cleanup installs an instance that drops every metric, as the one a process
// starts with. The tests and the benchmarks that run after it measure what
// they measure alone.
func countedMetrics(t *testing.T) *metrics.InmemSink {
	t.Helper()
	sink := metrics.NewInmemSink(metricsInterval, metricsRetain)
	_, err := metrics.NewGlobal(&metrics.Config{FilterDefault: true}, sink)
	require.NoError(t, err)
	t.Cleanup(func() {
		_, err := metrics.NewGlobal(&metrics.Config{}, &metrics.BlackholeSink{})
		assert.NoError(t, err)
	})
	return sink
}

// counted returns what the sink counted for the metric with the values of
// its tags
func counted(sink *metrics.InmemSink, d *metrics.Describe, tags ...string) float64 {
	want := d.Tags(tags...)
	var sum float64
	for _, interval := range sink.Data() {
		for _, c := range interval.Counters {
			if c.Name == d.Name && slices.Equal(c.Labels, want) {
				sum += c.Sum
			}
		}
	}
	return sum
}

// TestCountedMetrics counts with the sink of a test for the time of that
// test only: once it ended, the process counts nothing again, as before it.
// It is not parallel, as every test that installs the sink.
func TestCountedMetrics(t *testing.T) {
	tags := []string{signedRoot, "sign-metrics-restored", testOrgID().String()}
	var sink *metrics.InmemSink
	t.Run("installed", func(t *testing.T) {
		sink = countedMetrics(t)
		metricskey.CACertIssued.IncrCounter(1, tags...)
		assert.InDelta(t, 1, counted(sink, &metricskey.CACertIssued, tags...), 0)
	})
	metricskey.CACertIssued.IncrCounter(1, tags...)
	assert.InDelta(t, 1, counted(sink, &metricskey.CACertIssued, tags...), 0, "the sink of a test that ended counts no more")
}

// TestService_SignCheck_Metrics counts what a signing counts: a certificate
// that is issued once it is signed, or once its transaction commits for the
// certificate of a subordinate CA, and a failure for a request that is
// refused before the signature, at the creation and at the execution of a
// ceremony too, or that the key of the issuer does not sign. Each case signs
// with a profile of its own, which is a tag of the counters. The test is not
// parallel: it installs the metrics of the process for its time
// (countedMetrics), and its cases run together under it.
func TestService_SignCheck_Metrics(t *testing.T) {
	sink := countedMetrics(t)
	ctx := testCtx(orgAdminUser, "1")
	sign := func(c *signCheck, profile, label string) error {
		_, err := c.svc.SignCertificate(ctx, &privpb.SignCertificateRequest{
			Profile: profile,
			Request: requestFor(t, named("metrics.example.com")),
			Label:   label,
		})
		return err
	}
	issuerRequest := func(c *signCheck, profile, label string) *privpb.SignIssuerCertificateRequest {
		return &privpb.SignIssuerCertificateRequest{
			IssuerID: c.root.ID.String(),
			Profile:  profile,
			Request:  string(requestFor(t, named("Metrics CA"))),
			Label:    label,
		}
	}
	signIssuer := func(c *signCheck, profile, label string) error {
		_, err := c.svc.SignIssuerCertificate(ctx, issuerRequest(c, profile, label))
		return err
	}
	const notStored = "edge\x00"

	for i, tc := range []struct {
		name string
		// ca is true for the cases of the certificate of a subordinate CA
		ca bool
		// arrange runs before the counters are read, and returns the call
		// that is counted
		arrange func(t *testing.T, c *signCheck, profile string) func() error
		// code is the status of the call
		code           codes.Code
		issued, failed float64
	}{
		{
			name: "certificate that is issued",
			arrange: func(_ *testing.T, c *signCheck, profile string) func() error {
				return func() error { return sign(c, profile, "edge") }
			},
			code:   codes.OK,
			issued: 1,
		},
		{
			name: "certificate the check refuses",
			arrange: func(_ *testing.T, c *signCheck, profile string) func() error {
				return func() error { return sign(c, profile, notStored) }
			},
			code:   codes.InvalidArgument,
			failed: 1,
		},
		{
			name: "certificate the key of the issuer does not sign",
			arrange: func(t *testing.T, c *signCheck, profile string) func() error {
				// the first request loads the issuer with its key
				require.NoError(t, sign(c, profile, "edge"))
				c.kms.failed.Store(true)
				return func() error { return sign(c, profile, "edge") }
			},
			code:   codes.Internal,
			failed: 1,
		},
		{
			name: "issuer certificate that is issued",
			ca:   true,
			arrange: func(_ *testing.T, c *signCheck, profile string) func() error {
				return func() error { return signIssuer(c, profile, "tier") }
			},
			code:   codes.OK,
			issued: 1,
		},
		{
			name: "issuer certificate the check refuses",
			ca:   true,
			arrange: func(_ *testing.T, c *signCheck, profile string) func() error {
				return func() error { return signIssuer(c, profile, notStored) }
			},
			code:   codes.InvalidArgument,
			failed: 1,
		},
		{
			name: "issuer certificate the key of the issuer does not sign",
			ca:   true,
			arrange: func(t *testing.T, c *signCheck, profile string) func() error {
				require.NoError(t, signIssuer(c, profile, "tier"))
				c.kms.failed.Store(true)
				return func() error { return signIssuer(c, profile, "tier") }
			},
			code:   codes.Internal,
			failed: 1,
		},
		{
			name: "ceremony the check refuses at its creation",
			ca:   true,
			arrange: func(_ *testing.T, c *signCheck, profile string) func() error {
				return func() error {
					_, err := c.svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{
						IssuerCertificate: issuerRequest(c, profile, notStored),
					})
					return err
				}
			},
			code:   codes.InvalidArgument,
			failed: 1,
		},
		{
			name: "ceremony the check refuses at its execution",
			ca:   true,
			arrange: func(t *testing.T, c *signCheck, profile string) func() error {
				cer, err := c.svc.CreateCeremony(ctx, &privpb.CreateCeremonyRequest{
					IssuerCertificate: issuerRequest(c, profile, "tier"),
				})
				require.NoError(t, err)
				// the profile takes the subject of the request no longer
				changed := caProfileDef(profile, signedRoot)
				changed.AllowedFields = csrAllowed(false)
				c.addProfile(testOrgID(), xdb.ID(0), changed)
				c.registry.InvalidateProfile(testOrgID(), xdb.ID(0), profile)
				return func() error {
					_, err := c.svc.ExecuteCeremony(ctx, &privpb.ExecuteCeremonyRequest{ID: cer.ID})
					return err
				}
			},
			code:   codes.InvalidArgument,
			failed: 1,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			c := newSignCheck(t)
			profile := fmt.Sprintf("sign-metrics-%d", i)
			def := peerProfileDef(profile, signedRoot, "1h")
			if tc.ca {
				def = caProfileDef(profile, signedRoot)
			}
			c.addProfile(testOrgID(), xdb.ID(0), def)
			call := tc.arrange(t, c, profile)
			tags := []string{signedRoot, profile, testOrgID().String()}
			issued := counted(sink, &metricskey.CACertIssued, tags...)
			failed := counted(sink, &metricskey.CAFailSignCert, tags...)

			err := call()
			assert.Equal(t, tc.code, status.Code(err), "%v", err)
			assert.InDelta(t, tc.issued, counted(sink, &metricskey.CACertIssued, tags...)-issued, 0, metricskey.CACertIssued.Name)
			assert.InDelta(t, tc.failed, counted(sink, &metricskey.CAFailSignCert, tags...)-failed, 0, metricskey.CAFailSignCert.Name)
		})
	}
}
