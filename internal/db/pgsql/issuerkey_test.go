package pgsql_test

import (
	"sync"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// otherKeyID gives the row the key identifier that a certificate made with
// another method has for the same key: the rules of the issuer table are
// about the key (spki_sha256), which the identifier does not change
func otherKeyID(m *model.Issuer) *model.Issuer {
	m.Skid = certutil.SHA256Hex([]byte(m.Skid))[:len(m.Skid)]
	if m.Status == pb.IssuerStatus_External {
		m.Label = "upstream-" + m.Skid[:upstreamLabelKeyLen]
	}
	return m
}

// Test_Issuer_Key covers the key of an issuer that has it in the
// deployment: one row for a key, whatever key identifier a certificate
// gives it, whichever org or label, and also after the issuer is destroyed;
// and no org has that key as an upstream CA
func Test_Issuer_Key(t *testing.T) {
	_, org := setupOwnerAndOrg(t, "Test_Issuer_Key")
	_, other := setupOwnerAndOrg(t, "Test_Issuer_Key Other")

	root := testutils.NewTestCA(t, "Issuer Key Root", nil)
	l1 := testutils.NewTestCA(t, "Issuer Key L1", root)
	keyDigest := certutil.SHA256Hex(l1.Cert.RawSubjectPublicKeyInfo)

	held := registerIssuer(t, newTestIssuer(org.ID, xdb.ID(0), "KEYED", l1, pb.AuthorityType_Intermediate, xdb.ID(0)))
	assert.Equal(t, keyDigest, held.SpkiSha256)
	stored, err := provider.GetIssuer(ctx, held.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, keyDigest, stored.SpkiSha256)

	// another certificate of the key, which names it by another identifier
	again := func(orgID xdb.ID) *model.Issuer {
		m := otherKeyID(newTestIssuer(orgID, xdb.ID(0), "KEYED_AGAIN", l1.Renew(t), pb.AuthorityType_Intermediate, xdb.ID(0)))
		require.NotEqual(t, held.Skid, m.Skid)
		require.Equal(t, keyDigest, m.SpkiSha256)
		return m
	}
	refused := func(t *testing.T) {
		t.Helper()
		for _, orgID := range []xdb.ID{org.ID, other.ID} {
			_, err := provider.RegisterIssuer(ctx, again(orgID), nil)
			require.Error(t, err)
			assert.True(t, db.IsUniqueViolation(err, db.UniqueIssuerSpki), "%v", err)
			assert.False(t, db.IsUniqueViolation(err, db.UniqueIssuerSkid))
		}
		// the issuer answers for its key: no org has it as an upstream CA
		rows, err := provider.RegisterUpstreamIssuers(ctx, []*model.Issuer{otherKeyID(newUpstreamIssuer(other.ID, l1.Renew(t)))})
		require.NoError(t, err)
		assert.Empty(t, rows)
	}
	refused(t)

	// a key is not used again when its issuer is retired
	for _, status := range []pb.IssuerStatus_Enum{pb.IssuerStatus_Archived, pb.IssuerStatus_Destroyed} {
		_, err = provider.UpdateIssuer(ctx, &query.UpdateIssuerRequest{ID: held.ID.UInt64(), OrgID: org.ID.UInt64(), Status: status})
		require.NoError(t, err)
		refused(t)
	}
}

// Test_UpstreamIssuers_Key covers the key of an upstream CA: the deployment
// has one certificate for it, so a certificate that names the key by
// another identifier is refused as another certificate with the identifier
// is, whichever org brings it, and no issuer has that key in the deployment
func Test_UpstreamIssuers_Key(t *testing.T) {
	_, orgA := setupOwnerAndOrg(t, "Test_UpstreamIssuers_Key A")
	_, orgB := setupOwnerAndOrg(t, "Test_UpstreamIssuers_Key B")

	root := testutils.NewTestCA(t, "Upstream Key Root", nil)
	l1 := testutils.NewTestCA(t, "Upstream Key L1", root)
	row := upstreamRow(t, registerUpstream(t, orgA.ID, l1), l1)
	assert.Equal(t, certutil.SHA256Hex(l1.Cert.RawSubjectPublicKeyInfo), row.SpkiSha256)

	for _, orgID := range []xdb.ID{orgA.ID, orgB.ID} {
		reissued := otherKeyID(newUpstreamIssuer(orgID, l1.Renew(t)))
		require.NotEqual(t, row.Skid, reissued.Skid)
		require.Equal(t, row.SpkiSha256, reissued.SpkiSha256)
		_, err := provider.RegisterUpstreamIssuers(ctx, []*model.Issuer{reissued})
		require.ErrorIs(t, err, db.ErrUpstreamCertificate)

		held := otherKeyID(newTestIssuer(orgID, xdb.ID(0), "UPSTREAM_KEY", l1.Renew(t), pb.AuthorityType_Intermediate, xdb.ID(0)))
		_, err = provider.RegisterIssuer(ctx, held, nil)
		require.ErrorIs(t, err, db.ErrIssuerKeyConflict)
	}

	// the certificate that is registered is the one of every org
	again := upstreamRow(t, registerUpstream(t, orgB.ID, l1), l1)
	assert.Equal(t, row.Sha256, again.Sha256)
	list, err := provider.ListIssuers(ctx, &query.ListIssuersRequest{OrgID: orgB.ID.UInt64(), Status: pb.IssuerStatus_External, Limit: 10})
	require.NoError(t, err)
	assert.Len(t, list.Rows, 1)
}

// Test_UpstreamIssuers_KeyRace covers two orgs that register, at the same
// time, two certificates that name the key of one upstream CA by two
// identifiers: the deployment has one certificate for a key, so one of them
// is stored and the other is refused, whichever comes first
func Test_UpstreamIssuers_KeyRace(t *testing.T) {
	_, orgA := setupOwnerAndOrg(t, "Test_UpstreamIssuers_KeyRace A")
	_, orgB := setupOwnerAndOrg(t, "Test_UpstreamIssuers_KeyRace B")

	const rounds = 8
	root := testutils.NewTestCA(t, "Upstream Key Race Root", nil)
	for range rounds {
		l1 := testutils.NewTestCA(t, "Upstream Key Race L1", root)
		rows := []*model.Issuer{
			newUpstreamIssuer(orgA.ID, l1),
			otherKeyID(newUpstreamIssuer(orgB.ID, l1.Renew(t))),
		}
		require.NotEqual(t, rows[0].Skid, rows[1].Skid)
		require.Equal(t, rows[0].SpkiSha256, rows[1].SpkiSha256)

		errs := make([]error, len(rows))
		stored := make([][]*model.Issuer, len(rows))
		start := make(chan struct{})
		var wg sync.WaitGroup
		for i, row := range rows {
			wg.Go(func() {
				<-start
				stored[i], errs[i] = provider.RegisterUpstreamIssuers(ctx, []*model.Issuer{row})
			})
		}
		close(start)
		wg.Wait()
		t.Cleanup(func() {
			for _, res := range stored {
				for _, row := range res {
					_, _ = provider.DeleteIssuer(ctx, row.OrgID.UInt64(), row.ID.UInt64())
				}
			}
		})

		won := 0
		if errs[0] != nil {
			won = 1
		}
		lost := 1 - won
		require.NoError(t, errs[won])
		require.Len(t, stored[won], 1)
		assert.ErrorIs(t, errs[lost], db.ErrUpstreamCertificate)
		assert.Empty(t, stored[lost])
		_, err := provider.GetIssuerBySKID(ctx, rows[lost].Skid)
		assert.ErrorContains(t, err, "record not found", "one certificate for the key")
	}
}

// Test_LockIssuerKeys covers the locks that an operation takes for an issuer
// and the CAs above it before it registers either: its transaction holds
// them, so another one that registers one of the keys waits for it to end
func Test_LockIssuerKeys(t *testing.T) {
	_, org := setupOwnerAndOrg(t, "Test_LockIssuerKeys")
	_, other := setupOwnerAndOrg(t, "Test_LockIssuerKeys Other")

	root := testutils.NewTestCA(t, "Lock Keys Root", nil)
	l1 := testutils.NewTestCA(t, "Lock Keys L1", root)
	rows := []*model.Issuer{
		newTestIssuer(org.ID, xdb.ID(0), "LOCKED_KEYS", l1, pb.AuthorityType_Intermediate, xdb.ID(0)),
		newUpstreamIssuer(org.ID, root),
	}

	// the locks last as long as a transaction: there is none here
	err := provider.LockIssuerKeys(ctx, rows)
	assert.EqualError(t, err, "the locks of issuer keys are held by a transaction")

	done := make(chan error, 1)
	var stored []*model.Issuer
	t.Cleanup(func() {
		for _, row := range stored {
			_, _ = provider.DeleteIssuer(ctx, row.OrgID.UInt64(), row.ID.UInt64())
		}
	})
	err = provider.WithAuthorityTx(ctx, org.ID.UInt64(), false, func(tx db.AuthorityTx) error {
		var pid int
		err := tx.(db.Provider).QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid)
		if err != nil {
			return err
		}
		err = tx.LockIssuerKeys(ctx, rows)
		if err != nil {
			return err
		}
		// taken again by the registrations of the operation, at no cost
		err = tx.LockIssuerKeys(ctx, rows[1:])
		if err != nil {
			return err
		}

		// another org registers the root as its upstream CA
		go func() {
			var err error
			stored, err = provider.RegisterUpstreamIssuers(ctx, []*model.Issuer{newUpstreamIssuer(other.ID, root)})
			done <- err
		}()
		require.Eventually(t, func() bool {
			var waiting bool
			err := provider.QueryRowContext(ctx, blockedByQuery, pid).Scan(&waiting)
			return err == nil && waiting
		}, 10*time.Second, 5*time.Millisecond, "the registration waits for the key of the root")
		return nil
	})
	require.NoError(t, err)
	require.NoError(t, <-done)
	require.Len(t, stored, 1)
	assert.Equal(t, rows[1].Skid, stored[0].Skid)
}
