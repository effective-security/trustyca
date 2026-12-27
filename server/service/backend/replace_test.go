package backend

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
	"google.golang.org/protobuf/proto"
)

// renewalKeys is the key provider of the renewal tests, which keeps its keys
const renewalKeys = "renewals"

// renewal is the CA of the tests with a key provider whose keys are counted
type renewal struct {
	*testCA
	svc *Service
	ctx context.Context
	// kept has the keys the service makes
	kept *inmemcrypto.Provider
	// prov is the key provider over kept
	prov *uriProvider
}

// newRenewal returns a CA whose issuers are renewed. With store, the rows
// take the issuers the service registers.
func newRenewal(t *testing.T, store bool) *renewal {
	t.Helper()
	tca := newTestCA(t, gomock.NewController(t))
	dp, err := dataprotection.NewSymmetric([]byte(testDPSeed))
	require.NoError(t, err)
	kept := inmemcrypto.NewProvider()
	prov := &uriProvider{
		Provider:     kept,
		KeyManager:   kept,
		manufacturer: "TEST-" + renewalKeys,
		kind:         cryptoprov.ProviderTypeAWS,
	}
	kp, err := core.NewKeyProvider(renewalKeys, "keeps its keys", prov, nil, nil)
	require.NoError(t, err)
	tca.keys, err = core.NewKeys([]*core.KeyProvider{kp, tca.software}, dp)
	require.NoError(t, err)
	tca.registry = NewTestRegistry(t, tca.cadb, tca.keys, core.Options{})
	if store {
		tca.cadb.EXPECT().RegisterIssuer(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(tca.rows.registerIssuer).AnyTimes()
		tca.cadb.EXPECT().ActivateIssuer(gomock.Any(), gomock.Any()).DoAndReturn(tca.rows.activateIssuer).AnyTimes()
	}
	return &renewal{
		testCA: tca,
		svc:    tca.service(),
		ctx:    testCtx(orgAdminUser, "1"),
		kept:   kept,
		prov:   prov,
	}
}

// keyCount returns the number of keys the service made and did not destroy
func (r *renewal) keyCount(t *testing.T) int {
	t.Helper()
	res, err := r.kept.ListKeys(context.Background(), &cryptoprov.ListKeysRequest{})
	require.NoError(t, err)
	return len(res.Keys)
}

// status returns the stored status of an issuer
func (r *renewal) status(t *testing.T, id xdb.ID) pb.IssuerStatus_Enum {
	t.Helper()
	row, err := r.rows.getIssuer(context.Background(), id.UInt64())
	require.NoError(t, err)
	return row.Status
}

// replaceRequest is what the methods that replace an issuer have in common
type replaceRequest struct {
	label     string
	projectID string
	replaceID string
	typ       pb.AuthorityType_Enum
	config    *pb.IssuerConfig
}

// replaceMethods are the methods that make an Active issuer: activate makes
// one of a Pending issuer, which the call adds when the label has none
var replaceMethods = []struct {
	name string
	call func(t *testing.T, r *renewal, ctx context.Context, req *replaceRequest) (*pb.Issuer, error)
	// config tells that the request has the settings of the issuer
	config bool
}{
	{
		name:   "register",
		config: true,
		call: func(_ *testing.T, r *renewal, ctx context.Context, req *replaceRequest) (*pb.Issuer, error) {
			return r.svc.RegisterIssuer(ctx, &privpb.RegisterIssuerRequest{
				ProjectID: req.projectID,
				Label:     req.label,
				Type:      req.typ,
				Subject:   &pb.X509Subject{CommonName: "Renewed CA"},
				ParentID:  r.root.ID.String(),
				Profile:   testCAProfile,
				Config:    req.config,
				ReplaceID: req.replaceID,
			})
		},
	},
	{
		name: "activate",
		call: func(t *testing.T, r *renewal, ctx context.Context, req *replaceRequest) (*pb.Issuer, error) {
			var projectID xdb.ID
			if req.projectID != "" {
				projectID = xdb.NewID(testProject.ID.UInt64())
			}
			held, err := r.rows.getLabelIssuers(ctx, 1, projectID.UInt64(), req.label)
			require.NoError(t, err)
			var pending *model.Issuer
			for _, m := range held {
				if m.Status == pb.IssuerStatus_Pending {
					pending = m
				}
			}
			if pending == nil {
				pending = r.newPending(t, testOrgID(), projectID, req.label)
			}
			r.rows.update(pending.ID, func(m *model.Issuer) { m.Type = req.typ })
			offline := testutils.NewTestCA(t, "Offline Root", nil)
			return r.svc.ActivateIssuer(ctx, &privpb.ActivateIssuerRequest{
				ID:          pending.ID.String(),
				ProjectID:   req.projectID,
				Certificate: testutils.CertPEM(offline.SignCA(t, pending.CsrPem)),
				Root:        testutils.CertPEM(offline.Cert),
				ReplaceID:   req.replaceID,
			})
		},
	},
	{
		name:   "import",
		config: true,
		call: func(t *testing.T, r *renewal, ctx context.Context, req *replaceRequest) (*pb.Issuer, error) {
			root := testutils.NewTestCA(t, "Renewed Root", nil)
			crt := testutils.NewTestCA(t, "Renewed CA", root)
			return r.svc.ImportIssuer(ctx, &privpb.ImportIssuerRequest{
				ProjectID:   req.projectID,
				Label:       req.label,
				Type:        req.typ,
				Certificate: testutils.CertPEM(crt.Cert),
				Root:        testutils.CertPEM(root.Cert),
				KeyPem:      keyPEM(t, crt.Key),
				Config:      req.config,
				ReplaceID:   req.replaceID,
			})
		},
	},
}

// TestService_ReplaceIssuer covers what a registration, an activation and an
// import answer for a label, with and without the issuer they replace
func TestService_ReplaceIssuer(t *testing.T) {
	t.Parallel()

	tests := []struct {
		name string
		// setup changes the CA and the request
		setup func(t *testing.T, r *renewal, req *replaceRequest)
		// err is empty when the issuer is registered
		err string
		// archived tells that the issuer with the label is replaced
		archived bool
	}{
		{
			name: "the label has no active issuer",
			setup: func(_ *testing.T, r *renewal, _ *replaceRequest) {
				r.rows.update(r.issuer.ID, func(m *model.Issuer) { m.Status = pb.IssuerStatus_Archived })
			},
			archived: true,
		},
		{
			name: "the label is of a destroyed issuer",
			setup: func(_ *testing.T, r *renewal, _ *replaceRequest) {
				r.rows.update(r.issuer.ID, func(m *model.Issuer) { m.Status = pb.IssuerStatus_Destroyed })
			},
		},
		{
			name: "the label has only a pending issuer",
			setup: func(t *testing.T, r *renewal, req *replaceRequest) {
				r.newPending(t, testOrgID(), xdb.ID(0), "WAITS")
				req.label = "WAITS"
			},
		},
		{
			name: "the issuer to replace is archived",
			setup: func(_ *testing.T, r *renewal, req *replaceRequest) {
				r.rows.update(r.issuer.ID, func(m *model.Issuer) { m.Status = pb.IssuerStatus_Archived })
				req.replaceID = r.issuer.ID.String()
			},
			err:      "conflict: issuer 5004 is not the active issuer with the label L2_CA",
			archived: true,
		},
		{
			name: "a new label replaces nothing",
			setup: func(_ *testing.T, r *renewal, req *replaceRequest) {
				req.label = "NEW"
				req.replaceID = r.issuer.ID.String()
			},
			err: "conflict: issuer 5004 is not the active issuer with the label NEW",
		},
		{
			name: "the active issuer is not named",
			err:  "conflict: issuer label is already registered: L2_CA: ReplaceID 5004 replaces its active issuer",
		},
		{
			name: "the active issuer is replaced",
			setup: func(_ *testing.T, r *renewal, req *replaceRequest) {
				req.replaceID = r.issuer.ID.String()
			},
			archived: true,
		},
		{
			name: "an active issuer whose certificate has expired is replaced",
			setup: func(_ *testing.T, r *renewal, req *replaceRequest) {
				r.rows.update(r.issuer.ID, func(m *model.Issuer) { m.NotAfter = xdb.UTC(time.Now().Add(-time.Hour)) })
				req.replaceID = r.issuer.ID.String()
			},
			archived: true,
		},
		{
			name:  "the ID is invalid",
			setup: func(_ *testing.T, _ *renewal, req *replaceRequest) { req.replaceID = "x" },
			err:   "bad_request: invalid issuer ID",
		},
		{
			name:  "the issuer to replace does not exist",
			setup: func(_ *testing.T, _ *renewal, req *replaceRequest) { req.replaceID = "9999" },
			err:   "not_found: issuer not found",
		},
		{
			name: "the issuer to replace is of another org",
			setup: func(t *testing.T, r *renewal, req *replaceRequest) {
				req.replaceID = r.newRoot(t, xdb.NewID(2), xdb.ID(0), testIssuerLabel).ID.String()
			},
			err: "not_found: issuer not found",
		},
		{
			name: "the issuer to replace has another label",
			setup: func(_ *testing.T, r *renewal, req *replaceRequest) {
				req.replaceID = r.root.ID.String()
			},
			err: "conflict: issuer 5003 is not the active issuer with the label L2_CA",
		},
		{
			name: "the issuer to replace is pending",
			setup: func(t *testing.T, r *renewal, req *replaceRequest) {
				req.replaceID = r.newPending(t, testOrgID(), xdb.ID(0), testIssuerLabel).ID.String()
			},
			err: "conflict: issuer 5006 is not the active issuer with the label L2_CA",
		},
		{
			name: "the active issuer has another type",
			setup: func(_ *testing.T, r *renewal, req *replaceRequest) {
				req.typ = pb.AuthorityType_Intermediate
				req.replaceID = r.issuer.ID.String()
			},
			err: "bad_request: issuer 5004 has the type Issuing: an issuer of another type does not replace it, archive it first",
		},
		{
			name: "a project does not replace the issuer of the org",
			setup: func(_ *testing.T, r *renewal, req *replaceRequest) {
				req.projectID = testProject.ID.String()
				req.replaceID = r.issuer.ID.String()
			},
			err: "conflict: issuer 5004 is not the active issuer with the label L2_CA",
		},
		{
			name: "another call archives the issuer in between",
			setup: func(_ *testing.T, r *renewal, req *replaceRequest) {
				req.replaceID = r.issuer.ID.String()
				r.rows.onArchive = func() {
					r.rows.update(r.issuer.ID, func(m *model.Issuer) { m.Status = pb.IssuerStatus_Archived })
				}
			},
			err:      "conflict: issuer 5004 is no longer active",
			archived: true,
		},
	}
	for _, method := range replaceMethods {
		for _, tc := range tests {
			t.Run(method.name+"/"+tc.name, func(t *testing.T) {
				t.Parallel()
				r := newRenewal(t, true)
				req := &replaceRequest{label: testIssuerLabel, typ: pb.AuthorityType_Issuing}
				if tc.setup != nil {
					tc.setup(t, r, req)
				}
				before := r.keyCount(t)
				res, err := method.call(t, r, r.ctx, req)
				if tc.archived {
					assert.Equal(t, pb.IssuerStatus_Archived, r.status(t, r.issuer.ID))
				}
				if tc.err != "" {
					assert.EqualError(t, err, tc.err)
					assert.Equal(t, before, r.keyCount(t), "no key is left")
					if !tc.archived {
						assert.Equal(t, pb.IssuerStatus_Active, r.status(t, r.issuer.ID))
					}
					assert.Zero(t, r.events.count(pb.EventType_IssuerUpdated))
					assert.Zero(t, r.events.count(pb.EventType_IssuerRegistered))
					return
				}
				require.NoError(t, err)
				assert.Equal(t, pb.IssuerStatus_Active, res.Status)
				found, err := r.svc.GetIssuer(r.ctx, &privpb.GetIssuerRequest{Label: req.label})
				require.NoError(t, err)
				assert.Equal(t, res.ID, found.ID)

				evt := r.events.last(pb.EventType_IssuerUpdated)
				if req.replaceID == "" {
					assert.Nil(t, evt)
					return
				}
				require.NotNil(t, evt)
				assert.Equal(t, r.issuer.ID.UInt64(), evt.ReferenceID.UInt64())
				assert.Equal(t, uint64(1), evt.OrgID.UInt64())
				assert.Contains(t, evt.Description.String(), `issuer "L2_CA" archived: replaced by issuer `+res.ID)

				// the label signs with the new issuer at once
				storeCertificate(r.testCA)
				_, csrPEM := newCSR(t, "leaf.example.com")
				signed, err := r.svc.SignCertificate(r.ctx, &privpb.SignCertificateRequest{Profile: testProfile, Request: csrPEM})
				require.NoError(t, err)
				assert.Equal(t, res.SKID, signed.Certificate.IKID)

				// the same request again, as after a lost answer, replaces nothing
				keys, registered := r.keyCount(t), r.events.count(pb.EventType_IssuerRegistered)
				_, err = method.call(t, r, r.ctx, req)
				assert.EqualError(t, err, "conflict: issuer 5004 is not the active issuer with the label L2_CA")
				assert.Equal(t, keys, r.keyCount(t))
				assert.Equal(t, registered, r.events.count(pb.EventType_IssuerRegistered))
			})
		}

		// a member with a grant in the project reads the issuer of the org
		t.Run(method.name+"/a project admin", func(t *testing.T) {
			t.Parallel()
			r := newRenewal(t, true)
			_, err := method.call(t, r, testCtx(projectAdminUser, "1"), &replaceRequest{
				label:     testIssuerLabel,
				projectID: testProject.ID.String(),
				replaceID: r.issuer.ID.String(),
				typ:       pb.AuthorityType_Issuing,
			})
			assert.EqualError(t, err, "conflict: issuer 5004 is not the active issuer with the label L2_CA")
			assert.Equal(t, pb.IssuerStatus_Active, r.status(t, r.issuer.ID))
		})
	}
}

// TestService_ReplaceIssuer_Pending covers the registration of an issuer that
// waits for its certificate: it replaces nothing yet
func TestService_ReplaceIssuer_Pending(t *testing.T) {
	t.Parallel()
	r := newRenewal(t, true)
	pending := func() *privpb.RegisterIssuerRequest {
		return &privpb.RegisterIssuerRequest{
			Label:   testIssuerLabel,
			Type:    pb.AuthorityType_Issuing,
			Subject: &pb.X509Subject{CommonName: "Renewed CA"},
		}
	}

	req := pending()
	req.ReplaceID = r.issuer.ID.String()
	_, err := r.svc.RegisterIssuer(r.ctx, req)
	assert.EqualError(t, err, "bad_request: a Pending issuer replaces nothing: its activation names the issuer to replace")
	assert.Zero(t, r.keyCount(t))

	res, err := r.svc.RegisterIssuer(r.ctx, pending())
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Pending, res.Status)
	assert.Equal(t, pb.IssuerStatus_Active, r.status(t, r.issuer.ID))
	assert.Equal(t, 1, r.keyCount(t))
	// it has the settings of the issuer it will replace
	assert.Equal(t, []string{testOCSPProfile}, res.Config.AllowedProfiles)

	_, err = r.svc.RegisterIssuer(r.ctx, pending())
	assert.EqualError(t, err, "conflict: issuer label is already registered: L2_CA")
	assert.Equal(t, 1, r.keyCount(t))
}

// TestService_ReplaceIssuer_Config covers the settings of an issuer that is
// registered without them under the label of an Active one
func TestService_ReplaceIssuer_Config(t *testing.T) {
	t.Parallel()
	old := func() *pb.IssuerConfig {
		return &pb.IssuerConfig{
			AiaURL:               metaAiaURL,
			CrlURL:               metaCrlURL,
			OcspURL:              "http://ocsp.example.com",
			AllowedProfiles:      []string{testOCSPProfile, "any-peer"},
			DelegatedOcspProfile: testOCSPProfile,
			OcspExpiry:           "8h",
		}
	}
	setup := func(t *testing.T, cfg *pb.IssuerConfig) *renewal {
		t.Helper()
		r := newRenewal(t, true)
		r.rows.update(r.issuer.ID, func(m *model.Issuer) { require.NoError(t, m.SetConfig(cfg)) })
		r.testCA.addProfile(testOrgID(), xdb.ID(0), peerProfileDef("any-peer", model.AnyIssuerLabel, "1h"))
		return r
	}

	for _, method := range replaceMethods {
		if !method.config {
			continue
		}
		replace := func(t *testing.T, r *renewal, cfg *pb.IssuerConfig) (*pb.Issuer, error) {
			return method.call(t, r, r.ctx, &replaceRequest{
				label:     testIssuerLabel,
				typ:       pb.AuthorityType_Issuing,
				replaceID: r.issuer.ID.String(),
				config:    cfg,
			})
		}
		t.Run(method.name+"/copied", func(t *testing.T) {
			t.Parallel()
			r := setup(t, old())
			// every address of the old issuer is inherited
			current, err := r.svc.GetIssuer(r.ctx, &privpb.GetIssuerRequest{ID: r.issuer.ID.String()})
			require.NoError(t, err)
			assert.Empty(t, current.UninheritedURLs)

			res, err := replace(t, r, nil)
			require.NoError(t, err)
			assert.True(t, proto.Equal(old(), res.Config), "%v", res.Config)
			// what the next renewal starts from: the key, and the CA profile
			// when a parent of the scope signed
			require.NotNil(t, res.KeySpec)
			assert.Equal(t, core.DefaultKeyAlgo, res.KeySpec.Algo)
			assert.EqualValues(t, core.DefaultKeySize, res.KeySpec.Size)
			if method.name == "register" {
				assert.Equal(t, testCAProfile, res.CAProfile)
			} else {
				assert.Empty(t, res.CAProfile, "the certificate was signed elsewhere")
			}

			// a profile for any issuer signs under the label as before
			storeCertificate(r.testCA)
			_, csrPEM := newCSR(t, "leaf.example.com")
			signed, err := r.svc.SignCertificate(r.ctx, &privpb.SignCertificateRequest{
				Profile:     "any-peer",
				IssuerLabel: testIssuerLabel,
				Request:     csrPEM,
			})
			require.NoError(t, err)
			assert.Equal(t, res.SKID, signed.Certificate.IKID)
		})
		t.Run(method.name+"/given", func(t *testing.T) {
			t.Parallel()
			r := setup(t, old())
			given := &pb.IssuerConfig{CrlExpiry: "24h"}
			res, err := replace(t, r, given)
			require.NoError(t, err)
			assert.True(t, proto.Equal(given, res.Config), "%v", res.Config)
		})
		for name, field := range map[string]func(cfg *pb.IssuerConfig){
			"AiaURL": func(cfg *pb.IssuerConfig) { cfg.AiaURL = "http://aia.example.com/issuing.crt" },
			"CrlURL": func(cfg *pb.IssuerConfig) { cfg.CrlURL = "http://aia.example.com/issuing.crl" },
		} {
			t.Run(method.name+"/fixed "+name, func(t *testing.T) {
				t.Parallel()
				cfg := old()
				field(cfg)
				r := setup(t, cfg)
				// the issuer says which address a request has to name, and the
				// list does too
				current, err := r.svc.GetIssuer(r.ctx, &privpb.GetIssuerRequest{ID: r.issuer.ID.String()})
				require.NoError(t, err)
				assert.Equal(t, []string{name}, urlFieldNames(current.UninheritedURLs))
				r.cadb.EXPECT().ListIssuers(gomock.Any(), gomock.Any()).DoAndReturn(
					func(ctx context.Context, q *query.ListIssuersRequest) (*model.IssuerResult, error) {
						assert.Equal(t, []uint64{r.issuer.ID.UInt64()}, q.IDs)
						row, err := r.rows.getIssuer(ctx, q.IDs[0])
						if err != nil {
							return nil, err
						}
						return &model.IssuerResult{Rows: model.IssuerSlice{row}}, nil
					})
				list, err := r.svc.ListIssuers(r.ctx, &privpb.ListIssuersRequest{IDs: []string{r.issuer.ID.String()}})
				require.NoError(t, err)
				require.Len(t, list.Issuers, 1)
				assert.Equal(t, []string{name}, urlFieldNames(list.Issuers[0].UninheritedURLs))

				_, err = replace(t, r, nil)
				assert.EqualError(t, err, "bad_request: invalid config: "+name+" of issuer 5004 is one fixed address, which is not copied: the request needs a Config")
				assert.Equal(t, pb.IssuerStatus_Active, r.status(t, r.issuer.ID))
				assert.Zero(t, r.keyCount(t))
				res, err := replace(t, r, cfg)
				require.NoError(t, err)
				assert.True(t, proto.Equal(cfg, res.Config), "%v", res.Config)
			})
		}
		t.Run(method.name+"/address no longer allowed", func(t *testing.T) {
			t.Parallel()
			cfg := old()
			cfg.AiaURL = metaOtherURL
			r := setup(t, cfg)
			r.withIssuerURLs(t, listedURLs())
			r.svc = r.service()
			_, err := replace(t, r, nil)
			assert.EqualError(t, err, metaAiaRefused)
			assert.Zero(t, r.keyCount(t))
		})
	}
}

// TestService_ReplaceIssuer_Failed destroys the new key when the new issuer
// is not stored
func TestService_ReplaceIssuer_Failed(t *testing.T) {
	t.Parallel()
	r := newRenewal(t, false)
	r.cadb.EXPECT().RegisterIssuer(gomock.Any(), gomock.Any(), gomock.Any()).DoAndReturn(
		func(context.Context, *model.Issuer, *model.RootCertificate) (*model.Issuer, error) {
			assert.Equal(t, 1, r.keyCount(t), "the key is made before the row")
			assert.Equal(t, pb.IssuerStatus_Archived, r.status(t, r.issuer.ID), "the label is freed before the row")
			return nil, assert.AnError
		})
	_, err := replaceMethods[0].call(t, r, r.ctx, &replaceRequest{
		label:     testIssuerLabel,
		typ:       pb.AuthorityType_Issuing,
		replaceID: r.issuer.ID.String(),
	})
	assert.EqualError(t, err, "unexpected: failed to register issuer")
	assert.Zero(t, r.keyCount(t))
	assert.Zero(t, r.events.count(pb.EventType_IssuerUpdated))
}

// importByURI returns the import of an issuer whose key is in the provider
// already, as a ceremony takes it
func (r *renewal) importByURI(t *testing.T, label string) *privpb.ImportIssuerRequest {
	t.Helper()
	key, err := r.kept.GenerateKey(r.ctx, &cryptoprov.GenerateKeyRequest{
		Label: core.KeyLabel(testOrgID(), xdb.ID(0), label),
		Type:  certutil.KeyTypeECDSA,
		Size:  256,
	})
	require.NoError(t, err)
	keyID, _, err := r.kept.IdentifyKey(r.ctx, key)
	require.NoError(t, err)
	uri, _, err := r.keys.KeyProviders()[0].Provider.ExportKey(r.ctx, keyID)
	require.NoError(t, err)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: pkix.Name{CommonName: "Imported CA"},
	}, key)
	require.NoError(t, err)
	offline := testutils.NewTestCA(t, "Offline Root", nil)
	crt := offline.SignCA(t, string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})))
	return &privpb.ImportIssuerRequest{
		Label:       label,
		Type:        pb.AuthorityType_Issuing,
		Certificate: testutils.CertPEM(crt),
		Root:        testutils.CertPEM(offline.Cert),
		KeyURI:      uri,
	}
}

// TestService_Ceremony_Replace covers a renewal under approvals: they are for
// the issuer that is replaced and for the settings the new one gets
func TestService_Ceremony_Replace(t *testing.T) {
	t.Parallel()
	operations := []struct {
		name   string
		config bool
		req    func(t *testing.T, r *renewal) *privpb.CreateCeremonyRequest
	}{
		{
			name:   "register",
			config: true,
			req: func(_ *testing.T, r *renewal) *privpb.CreateCeremonyRequest {
				return &privpb.CreateCeremonyRequest{IssuerKey: &privpb.RegisterIssuerRequest{
					Label:     testIssuerLabel,
					Type:      pb.AuthorityType_Issuing,
					Subject:   &pb.X509Subject{CommonName: "Renewed CA"},
					ParentID:  r.root.ID.String(),
					Profile:   testCAProfile,
					ReplaceID: r.issuer.ID.String(),
				}}
			},
		},
		{
			name: "activate",
			req: func(t *testing.T, r *renewal) *privpb.CreateCeremonyRequest {
				pending := r.newPending(t, testOrgID(), xdb.ID(0), testIssuerLabel)
				offline := testutils.NewTestCA(t, "Offline Root", nil)
				return &privpb.CreateCeremonyRequest{IssuerActivation: &privpb.ActivateIssuerRequest{
					ID:          pending.ID.String(),
					Certificate: testutils.CertPEM(offline.SignCA(t, pending.CsrPem)),
					Root:        testutils.CertPEM(offline.Cert),
					ReplaceID:   r.issuer.ID.String(),
				}}
			},
		},
		{
			name:   "import",
			config: true,
			req: func(t *testing.T, r *renewal) *privpb.CreateCeremonyRequest {
				req := r.importByURI(t, testIssuerLabel)
				req.ReplaceID = r.issuer.ID.String()
				return &privpb.CreateCeremonyRequest{IssuerImport: req}
			},
		},
	}
	for _, op := range operations {
		create := func(t *testing.T) (*renewal, *pb.Ceremony) {
			t.Helper()
			r := newRenewal(t, true)
			c, err := r.svc.CreateCeremony(r.ctx, op.req(t, r))
			require.NoError(t, err)
			assert.Equal(t, r.issuer.ID.String(), c.Preview.ReplaceID)
			assert.Equal(t, r.issuer.Sha256, c.Preview.ReplaceSha256)
			assert.Empty(t, c.Preview.ActiveID, "the issuer it replaces is named once")
			assert.Empty(t, c.Preview.ActiveSha256)
			assert.Equal(t, r.issuer.ID.String(), frozen(t, c)["ReplaceID"])
			assert.Equal(t, pb.IssuerStatus_Active, r.status(t, r.issuer.ID), "nothing is replaced yet")
			return r, c
		}
		t.Run(op.name+"/executed", func(t *testing.T) {
			t.Parallel()
			r, c := create(t)
			if op.config {
				cfg, ok := frozen(t, c)["Config"].(map[string]any)
				require.True(t, ok, "the approvers see the settings: %s", c.Request)
				assert.Equal(t, []any{testOCSPProfile}, cfg["AllowedProfiles"])
			}
			// what changes after the approval is not what was approved
			r.rows.update(r.issuer.ID, func(m *model.Issuer) {
				require.NoError(t, m.SetConfig(&pb.IssuerConfig{CrlExpiry: "1h"}))
			})
			done, err := r.svc.ExecuteCeremony(r.ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
			require.NoError(t, err)
			assert.Equal(t, pb.IssuerStatus_Active, done.Issuer.Status)
			assert.Equal(t, pb.IssuerStatus_Archived, r.status(t, r.issuer.ID))
			if op.config {
				assert.Equal(t, []string{testOCSPProfile}, done.Issuer.Config.AllowedProfiles)
				assert.Empty(t, done.Issuer.Config.CrlExpiry)
			}
		})
		t.Run(op.name+"/archived since", func(t *testing.T) {
			t.Parallel()
			r, c := create(t)
			r.rows.update(r.issuer.ID, func(m *model.Issuer) { m.Status = pb.IssuerStatus_Archived })
			keys := r.keyCount(t)
			_, err := r.svc.ExecuteCeremony(r.ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
			assert.EqualError(t, err, "conflict: issuer 5004 is not the active issuer with the label L2_CA")
			assert.Equal(t, keys, r.keyCount(t))
		})
	}

	// an old issuer without settings gives empty ones, which are frozen too:
	// later changes to it do not follow
	t.Run("no settings", func(t *testing.T) {
		t.Parallel()
		r := newRenewal(t, true)
		r.rows.setIssuerConfig(r.issuer.ID, "")
		c, err := r.svc.CreateCeremony(r.ctx, operations[0].req(t, r))
		require.NoError(t, err)
		r.rows.setIssuerConfig(r.issuer.ID, `{"CrlExpiry":"1h"}`)
		done, err := r.svc.ExecuteCeremony(r.ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
		require.NoError(t, err)
		assert.True(t, proto.Equal(new(pb.IssuerConfig), done.Issuer.Config), "%v", done.Issuer.Config)
	})

	// the key of a Pending issuer under a label that has an Active issuer is a
	// renewal: the approvers of the new key see the issuer, which the ceremony
	// does not replace
	t.Run("pending", func(t *testing.T) {
		t.Parallel()
		r := newRenewal(t, true)
		c, err := r.svc.CreateCeremony(r.ctx, &privpb.CreateCeremonyRequest{IssuerKey: &privpb.RegisterIssuerRequest{
			Label:   testIssuerLabel,
			Type:    pb.AuthorityType_Issuing,
			Subject: &pb.X509Subject{CommonName: "Renewed CA"},
		}})
		require.NoError(t, err)
		assert.Equal(t, r.issuer.ID.String(), c.Preview.ActiveID)
		assert.Equal(t, r.issuer.Sha256, c.Preview.ActiveSha256)
		assert.Empty(t, c.Preview.ReplaceID, "the activation names the issuer it replaces")
		assert.Empty(t, c.Preview.ReplaceSha256)
		_, named := frozen(t, c)["ReplaceID"]
		assert.False(t, named)

		done, err := r.svc.ExecuteCeremony(r.ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
		require.NoError(t, err)
		assert.Equal(t, pb.IssuerStatus_Pending, done.Issuer.Status)
		assert.Equal(t, pb.IssuerStatus_Active, r.status(t, r.issuer.ID), "nothing is replaced")
	})

	// a request approved for a free label does not get, at its execution, the
	// settings of an issuer that has the label since
	t.Run("active since", func(t *testing.T) {
		t.Parallel()
		r := newRenewal(t, true)
		c, err := r.svc.CreateCeremony(r.ctx, &privpb.CreateCeremonyRequest{IssuerKey: &privpb.RegisterIssuerRequest{
			Label:   "LATER",
			Type:    pb.AuthorityType_Issuing,
			Subject: &pb.X509Subject{CommonName: "Later CA"},
		}})
		require.NoError(t, err)
		assert.Empty(t, c.Preview.ReplaceID)
		assert.Empty(t, c.Preview.ActiveID, "the label has no Active issuer")
		assert.Empty(t, c.Preview.ActiveSha256)
		r.newRoot(t, testOrgID(), xdb.ID(0), "LATER")
		_, err = r.svc.ExecuteCeremony(r.ctx, &privpb.ExecuteCeremonyRequest{ID: c.ID})
		assert.EqualError(t, err, "conflict: the ceremony inputs changed, create a new ceremony")
		assert.Zero(t, r.keyCount(t))
	})
}

// urlFieldNames returns the names of the addresses of an issuer, as
// pb.IssuerConfig spells them
func urlFieldNames(fields []pb.IssuerURLField_Enum) []string {
	names := make([]string, len(fields))
	for i, f := range fields {
		names[i] = f.String()
	}
	return names
}
