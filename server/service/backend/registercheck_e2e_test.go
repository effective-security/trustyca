package backend_test

import (
	"context"
	"crypto"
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
	// checkedRootLabel and checkedCAProfile are the root of the org of the
	// test and the CA profile it signs with
	checkedRootLabel = "CHECKED_ROOT"
	checkedCAProfile = "checked_ca"
	// failedIssuer starts the refusal of a request of an issuer
	failedIssuer = "failed to create issuer: "
	// notText ends the refusal of a value that the database does not store
	notText = ": a NUL character or bytes that are not UTF-8"
	// deleteOrgCeremonies removes the ceremonies of an org with their
	// decisions; the argument is the org
	deleteOrgCeremonies = "DELETE FROM trustyca.ceremony WHERE org_id = $1"
)

// countedKeys is a crypto provider that counts the keys it is asked to make
type countedKeys struct {
	*inmemcrypto.Provider
	made atomic.Int32
}

func (p *countedKeys) GenerateKey(ctx context.Context, req *cryptoprov.GenerateKeyRequest) (crypto.PrivateKey, error) {
	p.made.Add(1)
	return p.Provider.GenerateKey(ctx, req)
}

// TestService_RegisterCheck_EndToEnd registers issuers over the configured
// database, which is the one that refuses a row: a request whose row it does
// not store is refused before a key is made, as a direct call and as a
// ceremony, and the longest subject a row holds is stored
func TestService_RegisterCheck_EndToEnd(t *testing.T) {
	e := newOrgProvidersEnv(t)
	prov := &countedKeys{Provider: inmemcrypto.NewProvider()}
	software, err := ca.NewKeyProvider(ca.SoftwareKeyProvider, "", prov, nil, nil)
	require.NoError(t, err)
	keys, err := ca.NewKeys([]*ca.KeyProvider{software}, e.dp)
	require.NoError(t, err)
	svc := backend.New(e.provider, e.provider, e.authorizer, ca.NewRegistry(e.provider, keys, ca.Options{}))
	o := e.org(t, svc, "Checked Rows")
	// registered before the first request of the test: the issuers and the
	// profiles go with the org (orgProvidersEnv.cleanup), and a ceremony,
	// which only a failure of the test stores, has no other removal
	t.Cleanup(func() {
		_, err := e.provider.ExecContext(context.Background(), deleteOrgCeremonies, o.id.UInt64())
		assert.NoError(t, err, "the ceremonies of the test are removed")
	})
	_, err = svc.RegisterProfile(o.ctx, &privpb.RegisterProfileRequest{
		Profile: &pb.CertProfile{
			Label:       checkedCAProfile,
			IssuerLabel: checkedRootLabel,
			Expiry:      "4000h",
			Backdate:    "30m",
			Usages:      []string{"cert sign", "crl sign"},
			CAConstraint: &pb.CAConstraint{
				IsCA:       true,
				MaxPathLen: -1,
			},
		},
	})
	require.NoError(t, err)
	root, err := svc.RegisterIssuer(o.ctx, rootRequest(checkedRootLabel, ""))
	require.NoError(t, err)
	stored := func() int {
		t.Helper()
		res, err := e.provider.ListIssuers(o.ctx, &query.ListIssuersRequest{
			OrgID: o.id.UInt64(),
			Limit: 100,
		})
		require.NoError(t, err)
		return len(res.Rows)
	}

	kinds := []struct {
		name    string
		request func(label string) *privpb.RegisterIssuerRequest
	}{
		{
			name:    "root",
			request: func(label string) *privpb.RegisterIssuerRequest { return rootRequest(label, "") },
		},
		{
			name: "signed",
			request: func(label string) *privpb.RegisterIssuerRequest {
				return &privpb.RegisterIssuerRequest{
					Label:    label,
					Type:     pb.AuthorityType_Issuing,
					Subject:  &pb.X509Subject{CommonName: label},
					ParentID: root.ID,
					Profile:  checkedCAProfile,
				}
			},
		},
		{
			name: "pending",
			request: func(label string) *privpb.RegisterIssuerRequest {
				return &privpb.RegisterIssuerRequest{
					Label:   label,
					Type:    pb.AuthorityType_Issuing,
					Subject: &pb.X509Subject{CommonName: label},
				}
			},
		},
	}
	longest := model.MaxLenForName - len("CN=")
	for i, tc := range []struct {
		name   string
		change func(req *privpb.RegisterIssuerRequest)
		// err is the refusal; empty when the issuer is stored
		err string
	}{
		{
			name:   "longest subject",
			change: func(req *privpb.RegisterIssuerRequest) { req.Subject.CommonName = strings.Repeat("a", longest) },
		},
		{
			name:   "subject that is too long",
			change: func(req *privpb.RegisterIssuerRequest) { req.Subject.CommonName = strings.Repeat("a", longest+1) },
			err:    "invalid subject length: 261",
		},
		{
			name:   "subject with a NUL character",
			change: func(req *privpb.RegisterIssuerRequest) { req.Subject.CommonName = "Checked\x00CA" },
			err:    "invalid subject" + notText,
		},
		{
			name: "settings with a NUL character",
			change: func(req *privpb.RegisterIssuerRequest) {
				req.Config = &pb.IssuerConfig{AllowedProfiles: []string{"a\x00b"}}
			},
			err: "invalid config" + notText,
		},
	} {
		for _, kind := range kinds {
			t.Run(kind.name+": "+tc.name, func(t *testing.T) {
				label := "CHECKED_" + strings.ToUpper(kind.name) + "_" + string(rune('A'+i))
				req := kind.request(label)
				tc.change(req)
				made, rows := prov.made.Load(), stored()

				if tc.err == "" {
					issuer, err := svc.RegisterIssuer(o.ctx, req)
					require.NoError(t, err)
					assert.Len(t, issuer.Subject, model.MaxLenForName)
					assert.Equal(t, made+1, prov.made.Load(), "one key is made")
					assert.Equal(t, rows+1, stored())
					return
				}

				_, err := svc.RegisterIssuer(o.ctx, req)
				requireStatus(t, err, codes.InvalidArgument, failedIssuer+tc.err)
				_, err = svc.CreateCeremony(o.ctx, &privpb.CreateCeremonyRequest{IssuerKey: req})
				requireStatus(t, err, codes.InvalidArgument, failedIssuer+tc.err, "the ceremony of the request")
				assert.Equal(t, made, prov.made.Load(), "the key provider is not asked for a key")
				assert.Equal(t, rows, stored(), "nothing is stored")
			})
		}
	}
	list, err := svc.ListCeremonies(o.ctx, &privpb.ListCeremoniesRequest{})
	require.NoError(t, err)
	assert.Empty(t, list.Ceremonies, "no ceremony is stored")
}
