package backend

import (
	"crypto"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"path"
	"strings"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"golang.org/x/crypto/ocsp"
)

const (
	keyLabel      = "KMS_CA"
	sameKeyMsg    = "conflict: issuer key is already registered: a renewal needs a new key"
	ocspByIssuer  = "http://aia.example.com/v1/ocspi/"
	ocspByRequest = "http://aia.example.com/v1/ocsp"
)

// reissued returns a CA certificate of the public key from another root, with
// an identifier derived from the key by another method than the one of the CA
// (RFC 7093, which x509 takes for a template without an identifier), and the
// root
func reissued(t *testing.T, pub crypto.PublicKey) (string, string) {
	t.Helper()
	root := testutils.NewTestCA(t, "Another Root", nil)
	der, err := x509.CreateCertificate(rand.Reader, &x509.Certificate{
		SerialNumber:          big.NewInt(time.Now().UnixNano()),
		Subject:               pkix.Name{CommonName: "Reissued CA"},
		NotBefore:             time.Now().Add(-time.Hour),
		NotAfter:              time.Now().AddDate(1, 0, 0),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}, root.Cert, pub, root.Key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der})), testutils.CertPEM(root.Cert)
}

// TestService_ReplaceIssuer_SameKey refuses a new issuer with the key of the
// one it replaces, whose destruction would take the key of both: the
// identifiers of the two certificates differ
func TestService_ReplaceIssuer_SameKey(t *testing.T) {
	t.Parallel()

	// publishes checks that the issuer is Active and publishes with its key
	publishes := func(t *testing.T, r *renewal, issuer *pb.Issuer) {
		t.Helper()
		id, err := xdb.ParseID(issuer.ID)
		require.NoError(t, err)
		assert.Equal(t, pb.IssuerStatus_Active, r.status(t, id))
		assert.Equal(t, 1, r.keyCount(t))
		r.registry.Purge()
		newCrlStore(r.rows).serve(r.cadb)
		res, err := r.svc.PublishCrls(r.ctx, &privpb.PublishCrlsRequest{IKID: issuer.SKID})
		require.NoError(t, err)
		assert.Len(t, res.Crls, 1)
	}

	t.Run("import", func(t *testing.T) {
		t.Parallel()
		r := newRenewal(t, true)
		req := r.importByURI(t, keyLabel)
		old, err := r.svc.ImportIssuer(r.ctx, req)
		require.NoError(t, err)

		crt, err := certutil.ParseFromPEM([]byte(req.Certificate))
		require.NoError(t, err)
		req.Certificate, req.Root = reissued(t, crt.PublicKey)
		again, err := certutil.ParseFromPEM([]byte(req.Certificate))
		require.NoError(t, err)
		require.NotEqual(t, crt.SubjectKeyId, again.SubjectKeyId)
		req.ReplaceID = old.ID
		_, err = r.svc.ImportIssuer(r.ctx, req)
		assert.EqualError(t, err, sameKeyMsg)
		_, err = r.svc.CreateCeremony(r.ctx, &privpb.CreateCeremonyRequest{IssuerImport: req})
		assert.EqualError(t, err, sameKeyMsg)
		publishes(t, r, old)
	})

	t.Run("activate", func(t *testing.T) {
		t.Parallel()
		r := newRenewal(t, true)
		pending, err := r.svc.RegisterIssuer(r.ctx, &privpb.RegisterIssuerRequest{
			Label:   keyLabel,
			Type:    pb.AuthorityType_Issuing,
			Subject: &pb.X509Subject{CommonName: "Pending CA"},
		})
		require.NoError(t, err)
		id, err := xdb.ParseID(pending.ID)
		require.NoError(t, err)
		row, err := r.rows.getIssuer(r.ctx, id.UInt64())
		require.NoError(t, err)

		// the key of the Pending issuer is imported as the Active one
		offline := testutils.NewTestCA(t, "Offline Root", nil)
		crt := offline.SignCA(t, pending.Csr)
		certificate, root := reissued(t, crt.PublicKey)
		active, err := r.svc.ImportIssuer(r.ctx, &privpb.ImportIssuerRequest{
			Label:       keyLabel,
			Type:        pb.AuthorityType_Issuing,
			Certificate: certificate,
			Root:        root,
			KeyURI:      row.KeyID,
		})
		require.NoError(t, err)

		_, err = r.svc.ActivateIssuer(r.ctx, &privpb.ActivateIssuerRequest{
			ID:          pending.ID,
			Certificate: testutils.CertPEM(crt),
			Root:        testutils.CertPEM(offline.Cert),
			ReplaceID:   active.ID,
		})
		assert.EqualError(t, err, sameKeyMsg)
		assert.Equal(t, pb.IssuerStatus_Pending, r.status(t, id))
		publishes(t, r, active)
	})
}

// TestService_ReplaceIssuer_Responder refuses a new issuer whose settings
// name a delegated OCSP responder the CA cannot load it with: it would sign
// nothing, and the issuer it replaces is archived for good
func TestService_ReplaceIssuer_Responder(t *testing.T) {
	t.Parallel()
	const responder = "responder"
	allowed := &pb.IssuerConfig{
		AllowedProfiles:      []string{responder},
		DelegatedOcspProfile: responder,
	}
	tests := []struct {
		name    string
		profile *pb.CertProfile
		config  *pb.IssuerConfig
		// err is empty when the issuer is replaced
		err string
	}{
		{
			name:    "bound to any issuer and not allowed",
			profile: ocspProfileDef(responder),
			config:  &pb.IssuerConfig{DelegatedOcspProfile: responder},
			err:     `delegated OCSP profile "responder" is not bound to the issuer`,
		},
		{
			name: "bound to another issuer",
			profile: func() *pb.CertProfile {
				def := ocspProfileDef(responder)
				def.IssuerLabel = testRootLabel
				return def
			}(),
			config: allowed,
			err:    `delegated OCSP profile "responder" is not bound to the issuer`,
		},
		{
			name:   "missing",
			config: allowed,
			err:    `delegated OCSP profile "responder" is not found`,
		},
		{
			name:    "not a responder profile",
			profile: peerProfileDef(responder, model.AnyIssuerLabel, "168h"),
			config:  allowed,
			err:     `issuer "L2_CA": delegated_ocsp_profile "responder" extended key usage must include "ocsp signing"`,
		},
		{
			name:    "allowed",
			profile: ocspProfileDef(responder),
			config:  allowed,
		},
		{
			name: "bound to the label",
			profile: func() *pb.CertProfile {
				def := ocspProfileDef(responder)
				def.IssuerLabel = testIssuerLabel
				return def
			}(),
			config: &pb.IssuerConfig{DelegatedOcspProfile: responder},
		},
	}
	for _, method := range replaceMethods {
		for _, tc := range tests {
			t.Run(method.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				r := newRenewal(t, true)
				if tc.profile != nil {
					r.testCA.addProfile(testOrgID(), xdb.ID(0), tc.profile)
				}
				prefix := "bad_request: invalid config: "
				if !method.config {
					// an activation takes the settings the Pending issuer has
					pending := r.newPending(t, testOrgID(), xdb.ID(0), testIssuerLabel)
					r.rows.update(pending.ID, func(m *model.Issuer) { require.NoError(t, m.SetConfig(tc.config)) })
					prefix = "conflict: invalid config of issuer " + pending.ID.String() + ": "
				}
				keys := r.keyCount(t)
				res, err := method.call(t, r, r.ctx, &replaceRequest{
					label:     testIssuerLabel,
					typ:       pb.AuthorityType_Issuing,
					replaceID: r.issuer.ID.String(),
					config:    tc.config,
				})
				signer := r.issuer.Skid
				if tc.err != "" {
					assert.EqualError(t, err, prefix+tc.err)
					assert.Equal(t, pb.IssuerStatus_Active, r.status(t, r.issuer.ID))
					assert.Equal(t, keys, r.keyCount(t), "no key is made")
				} else {
					require.NoError(t, err)
					assert.Equal(t, pb.IssuerStatus_Archived, r.status(t, r.issuer.ID))
					signer = res.SKID
				}

				// the label signs, whichever issuer has it
				r.registry.Purge()
				storeCertificate(r.testCA)
				_, csrPEM := newCSR(t, "leaf.example.com")
				signed, err := r.svc.SignCertificate(r.ctx, &privpb.SignCertificateRequest{Profile: testProfile, Request: csrPEM})
				require.NoError(t, err)
				assert.Equal(t, signer, signed.Certificate.IKID)
			})
		}
	}
}

// TestService_ReplaceIssuer_OcspURL checks the OCSP address of the
// certificates a renewed issuer signs: the one of a request without settings
// answers for them, and the one of the old issuer is not copied
func TestService_ReplaceIssuer_OcspURL(t *testing.T) {
	t.Parallel()
	settings := func(ocspURL string) *pb.IssuerConfig {
		return &pb.IssuerConfig{
			AllowedProfiles:      []string{testOCSPProfile},
			DelegatedOcspProfile: testOCSPProfile,
			OcspURL:              ocspURL,
		}
	}
	tests := []struct {
		name string
		// old is the address of the old issuer with the key identifier
		old func(skid string) string
		// refused tells that the address is not copied: the request then
		// gives one with the issuer in it
		refused bool
		// exp is the address in a certificate of the new issuer
		exp func(skid string) string
	}{
		{
			name:    "the address of the old issuer",
			old:     func(skid string) string { return ocspByIssuer + skid },
			refused: true,
			exp:     func(skid string) string { return ocspByIssuer + skid },
		},
		{
			name:    "the address of the old issuer in upper case",
			old:     func(skid string) string { return ocspByIssuer + strings.ToUpper(skid) },
			refused: true,
			exp:     func(skid string) string { return ocspByIssuer + skid },
		},
		{
			name: "a responder of several issuers",
			old:  func(string) string { return ocspByRequest },
			exp:  func(string) string { return ocspByRequest },
		},
		{
			name: "a template",
			old:  func(string) string { return ocspByIssuer + ":ISSUER_ID" },
			exp:  func(skid string) string { return ocspByIssuer + skid },
		},
	}
	for _, method := range replaceMethods {
		if !method.config {
			continue
		}
		for _, tc := range tests {
			t.Run(method.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				r := newRenewal(t, true)
				r.rows.update(r.issuer.ID, func(m *model.Issuer) {
					require.NoError(t, m.SetConfig(settings(tc.old(m.Skid))))
				})
				req := &replaceRequest{
					label:     testIssuerLabel,
					typ:       pb.AuthorityType_Issuing,
					replaceID: r.issuer.ID.String(),
				}
				if tc.refused {
					_, err := method.call(t, r, r.ctx, req)
					assert.EqualError(t, err, "bad_request: invalid config: OcspURL of issuer 5004 is the address of that issuer, which is not copied: the request needs a Config")
					assert.Equal(t, pb.IssuerStatus_Active, r.status(t, r.issuer.ID))
					assert.Zero(t, r.keyCount(t))
					req.config = settings(ocspByIssuer + ":ISSUER_ID")
				}
				renewed, err := method.call(t, r, r.ctx, req)
				require.NoError(t, err)

				storeCertificate(r.testCA)
				_, csrPEM := newCSR(t, "leaf.example.com")
				signed, err := r.svc.SignCertificate(r.ctx, &privpb.SignCertificateRequest{Profile: testProfile, Request: csrPEM})
				require.NoError(t, err)
				leaf, err := certutil.ParseFromPEM([]byte(signed.Certificate.Pem))
				require.NoError(t, err)
				address := tc.exp(renewed.SKID)
				require.Equal(t, []string{address}, leaf.OCSPServer)

				// the AIA takes the issuer from the address, when it has one
				ikid := ""
				if strings.HasPrefix(address, ocspByIssuer) {
					ikid = path.Base(address)
				}
				issuer, err := certutil.ParseFromPEM([]byte(renewed.Certificate))
				require.NoError(t, err)
				der, err := ocsp.CreateRequest(leaf, issuer, &ocsp.RequestOptions{Hash: crypto.SHA1})
				require.NoError(t, err)
				r.cadb.EXPECT().GetCertificateByIssuerSerial(gomock.Any(), renewed.SKID, leaf.SerialNumber.String()).
					Return(&model.Certificate{ID: xdb.NewID(6), Status: pb.CertificateStatus_Active}, nil)
				answer, err := r.svc.SignOCSP(serviceCtx("trustyca-aia"), &pb.OCSPRequest{Der: der, IKID: ikid})
				require.NoError(t, err)
				status, err := ocsp.ParseResponseForCert(answer.Der, leaf, issuer)
				require.NoError(t, err)
				assert.Equal(t, ocsp.Good, status.Status)
			})
		}
	}
}
