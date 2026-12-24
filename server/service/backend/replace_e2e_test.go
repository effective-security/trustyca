package backend_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"sync"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
	"google.golang.org/grpc/codes"
	"google.golang.org/protobuf/proto"
)

const (
	renewedLabel   = "RENEWED"
	renewedProfile = "renewed_peer"
	// renewals is the number of calls that replace one issuer at once
	renewals = 4
)

// TestService_ReplaceIssuer_EndToEnd replaces an issuer over the configured
// database: a renewal that fails leaves the old issuer Active, of the ones
// that run at once on two instances one succeeds, and the others leave
// nothing
func TestService_ReplaceIssuer_EndToEnd(t *testing.T) {
	e := newOrgProvidersEnv(t)
	svc, other := e.instance(t, false), e.instance(t, false)
	o := e.org(t, svc, "Renewals")
	active := func() []string {
		t.Helper()
		res, err := e.provider.ListIssuers(o.ctx, &query.ListIssuersRequest{OrgID: o.id.UInt64(), Limit: 100})
		require.NoError(t, err)
		var ids []string
		for _, m := range res.Rows {
			if m.Label == renewedLabel && m.Status == pb.IssuerStatus_Active {
				ids = append(ids, m.ID.String())
			}
		}
		return ids
	}

	old, err := svc.RegisterIssuer(o.ctx, rootRequest(renewedLabel, ""))
	require.NoError(t, err)

	// the key of the new issuer is the one of another issuer: the insert is
	// refused after the old issuer was archived, and that is rolled back
	taken := testutils.NewTestCA(t, "Taken Root", nil)
	key, err := x509.MarshalPKCS8PrivateKey(taken.Key)
	require.NoError(t, err)
	imported := &privpb.ImportIssuerRequest{
		Label:       "TAKEN",
		Type:        pb.AuthorityType_Root,
		Certificate: testutils.CertPEM(taken.Cert),
		KeyPem:      string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: key})),
	}
	_, err = svc.ImportIssuer(o.ctx, imported)
	require.NoError(t, err)
	imported.Label = renewedLabel
	imported.ReplaceID = old.ID
	_, err = svc.ImportIssuer(o.ctx, imported)
	requireStatus(t, err, codes.AlreadyExists, "issuer key is already registered")
	assert.Equal(t, []string{old.ID}, active())

	// two instances replace it at once
	var wg sync.WaitGroup
	results := make([]*pb.Issuer, renewals)
	errs := make([]error, renewals)
	start := make(chan struct{})
	for i := range renewals {
		instance := svc
		if i%2 == 1 {
			instance = other
		}
		ctx := memberCtx(e.member(t, o), old.OrgID)
		wg.Go(func() {
			<-start
			req := rootRequest(renewedLabel, "")
			req.ReplaceID = old.ID
			results[i], errs[i] = instance.RegisterIssuer(ctx, req)
		})
	}
	close(start)
	wg.Wait()
	var renewed *pb.Issuer
	for i, err := range errs {
		if err == nil {
			require.Nil(t, renewed, "one renewal succeeds")
			renewed = results[i]
			continue
		}
		requireCode(t, err, codes.FailedPrecondition)
	}
	require.NotNil(t, renewed, "%v", errs)
	assert.Equal(t, []string{renewed.ID}, active())
	row, err := e.provider.GetIssuer(o.ctx, mustID(t, old.ID))
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Archived, row.Status)

	// both roots stay trust anchors of the org
	roots, err := svc.ListRoots(o.ctx, &privpb.ListRootsRequest{})
	require.NoError(t, err)
	var anchors []string
	for _, r := range roots.Roots {
		anchors = append(anchors, r.SKID)
	}
	assert.Contains(t, anchors, old.SKID)
	assert.Contains(t, anchors, renewed.SKID)
}

// TestService_RenewPending renews an issuer whose parent is offline, over the
// configured database: the label signs with the old issuer until the new one
// is activated, and the old one keeps its OCSP and its CRL
func TestService_RenewPending(t *testing.T) {
	e := newOrgProvidersEnv(t)
	svc := e.instance(t, false)
	o := e.org(t, svc, "Offline Renewals")
	offline := testutils.NewTestCA(t, "Offline Root", nil)

	_, err := svc.RegisterProfile(o.ctx, &privpb.RegisterProfileRequest{
		Profile: &pb.CertProfile{
			Label:       e2eOCSPProfile,
			IssuerLabel: model.AnyIssuerLabel,
			Expiry:      "168h",
			Backdate:    "30m",
			Usages:      []string{"digital signature", "ocsp signing"},
			OcspNoCheck: true,
		},
	})
	require.NoError(t, err)
	settings := &pb.IssuerConfig{
		AllowedProfiles:      []string{e2eOCSPProfile},
		DelegatedOcspProfile: e2eOCSPProfile,
	}

	register := func(cfg *pb.IssuerConfig) *pb.Issuer {
		t.Helper()
		res, err := svc.RegisterIssuer(o.ctx, &privpb.RegisterIssuerRequest{
			Label:   renewedLabel,
			Type:    pb.AuthorityType_Issuing,
			Subject: &pb.X509Subject{CommonName: "Issuing CA"},
			Config:  cfg,
		})
		require.NoError(t, err)
		assert.Equal(t, pb.IssuerStatus_Pending, res.Status)
		return res
	}
	activation := func(pending *pb.Issuer, replaceID string) *privpb.ActivateIssuerRequest {
		return &privpb.ActivateIssuerRequest{
			ID:          pending.ID,
			Certificate: testutils.CertPEM(offline.SignCA(t, pending.Csr)),
			Root:        testutils.CertPEM(offline.Cert),
			ReplaceID:   replaceID,
		}
	}
	sign := func() *pb.Certificate {
		t.Helper()
		res, err := svc.SignCertificate(o.ctx, &privpb.SignCertificateRequest{
			Profile: renewedProfile,
			Request: newCSR(t, "leaf.example.com"),
		})
		require.NoError(t, err)
		id := mustID(t, res.Certificate.ID)
		t.Cleanup(func() { _, _ = e.provider.DeleteCertificate(context.Background(), o.id.UInt64(), id) })
		return res.Certificate
	}

	old, err := svc.ActivateIssuer(o.ctx, activation(register(settings), ""))
	require.NoError(t, err)
	_, err = svc.RegisterProfile(o.ctx, &privpb.RegisterProfileRequest{
		Profile: &pb.CertProfile{
			Label:       renewedProfile,
			IssuerLabel: renewedLabel,
			Expiry:      "24h",
			Backdate:    "30m",
			Usages:      []string{"signing", "server auth"},
		},
	})
	require.NoError(t, err)
	before := sign()
	assert.Equal(t, old.SKID, before.IKID)

	// a Pending issuer beside it changes nothing, nor does its removal
	pending := register(nil)
	assert.Equal(t, old.SKID, sign().IKID)
	_, err = svc.DeleteIssuer(o.ctx, &privpb.DeleteIssuerRequest{ID: pending.ID})
	require.NoError(t, err)
	assert.Equal(t, old.SKID, sign().IKID)
	pending = register(nil)
	assert.True(t, proto.Equal(settings, pending.Config), "%v", pending.Config)
	found, err := svc.GetIssuer(o.ctx, &privpb.GetIssuerRequest{Label: renewedLabel})
	require.NoError(t, err)
	assert.Equal(t, old.ID, found.ID)

	// the activation names the issuer it replaces
	_, err = svc.ActivateIssuer(o.ctx, activation(pending, ""))
	requireStatus(t, err, codes.AlreadyExists,
		"issuer label is already registered: "+renewedLabel+": ReplaceID "+old.ID+" replaces its active issuer")
	assert.Equal(t, old.SKID, sign().IKID)
	renewed, err := svc.ActivateIssuer(o.ctx, activation(pending, old.ID))
	require.NoError(t, err)
	assert.Equal(t, pending.ID, renewed.ID)
	assert.Equal(t, renewed.SKID, sign().IKID)

	// the replaced issuer answers for what it signed
	archived, err := svc.GetIssuer(o.ctx, &privpb.GetIssuerRequest{ID: old.ID})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Archived, archived.Status)
	oldCert, err := certutil.ParseFromPEM([]byte(old.Certificate))
	require.NoError(t, err)
	leaf, err := certutil.ParseFromPEM([]byte(before.Pem))
	require.NoError(t, err)
	status := func() int {
		t.Helper()
		der, err := ocsp.CreateRequest(leaf, oldCert, nil)
		require.NoError(t, err)
		res, err := svc.SignOCSP(o.ctx, &pb.OCSPRequest{Der: der, IKID: old.SKID})
		require.NoError(t, err)
		parsed, err := ocsp.ParseResponseForCert(res.Der, leaf, oldCert)
		require.NoError(t, err)
		return parsed.Status
	}
	assert.Equal(t, ocsp.Good, status())
	_, err = svc.RevokeCertificate(o.ctx, &privpb.RevokeCertificateRequest{ID: before.ID, Reason: pb.ReasonCode_Superseded})
	require.NoError(t, err)
	assert.Equal(t, ocsp.Revoked, status())
	published, err := svc.PublishCrls(o.ctx, &privpb.PublishCrlsRequest{IKID: old.SKID, Force: true})
	require.NoError(t, err)
	require.Len(t, published.Crls, 1)
	block, _ := pem.Decode([]byte(published.Crls[0].Pem))
	require.NotNil(t, block)
	crl, err := x509.ParseRevocationList(block.Bytes)
	require.NoError(t, err)
	require.NoError(t, crl.CheckSignatureFrom(oldCert))
	require.Len(t, crl.RevokedCertificateEntries, 1)
	assert.Equal(t, 0, leaf.SerialNumber.Cmp(crl.RevokedCertificateEntries[0].SerialNumber))
}
