package backend_test

import (
	"crypto/x509"
	"encoding/pem"
	"sync"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

const (
	renewedLabel = "RENEWED"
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
