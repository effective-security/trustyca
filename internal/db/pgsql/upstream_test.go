package pgsql_test

import (
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"strconv"
	"sync"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// upstreamLabelKeyLen is the number of characters of the key identifier in
// the label of the rows the tests register
const upstreamLabelKeyLen = 16

// newUpstreamIssuer builds the row an org has of an upstream CA: External,
// org-wide, with the certificate and no key
func newUpstreamIssuer(orgID xdb.ID, ca *testutils.TestCA) *model.Issuer {
	m := &model.Issuer{
		OrgID:  orgID,
		Type:   pb.AuthorityType_Intermediate,
		Status: pb.IssuerStatus_External,
	}
	if ca.Parent == nil {
		m.Type = pb.AuthorityType_Root
	}
	m.SetCertificate(ca.Cert, testutils.CertPEM(ca.Cert), ca.ChainPEM(), testutils.CertPEM(ca.Root().Cert))
	m.Label = "upstream-" + m.Skid[:upstreamLabelKeyLen]
	return m
}

// registerUpstream registers the upstream CAs of the org and deletes the
// rows after the test
func registerUpstream(t *testing.T, orgID xdb.ID, cas ...*testutils.TestCA) []*model.Issuer {
	t.Helper()
	rows := make([]*model.Issuer, len(cas))
	for i, ca := range cas {
		rows[i] = newUpstreamIssuer(orgID, ca)
	}
	res, err := provider.RegisterUpstreamIssuers(ctx, rows)
	require.NoError(t, err)
	t.Cleanup(func() {
		for _, row := range res {
			_, _ = provider.DeleteIssuer(ctx, row.OrgID.UInt64(), row.ID.UInt64())
		}
	})
	return res
}

// upstreamRow returns the row of the CA among the registered ones
func upstreamRow(t *testing.T, rows []*model.Issuer, ca *testutils.TestCA) *model.Issuer {
	t.Helper()
	skid := newUpstreamIssuer(xdb.NewID(1), ca).Skid
	for _, row := range rows {
		if row.Skid == skid {
			return row
		}
	}
	require.Failf(t, "upstream row not found", "skid %s", skid)
	return nil
}

// newUpstreamCrl builds the CRL of an upstream CA as the org of the row
// imports it
func newUpstreamCrl(row *model.Issuer, number int64, thisUpdate xdb.Time, pem string) *model.Crl {
	return &model.Crl{
		OrgID:      row.OrgID,
		IssuerID:   row.ID,
		Ikid:       row.Skid,
		CrlNumber:  number,
		ThisUpdate: thisUpdate,
		NextUpdate: thisUpdate.Add(30 * 24 * time.Hour),
		Pem:        pem,
	}
}

// requireStaleCrl checks that an import was refused as not newer than the
// last CRL of the upstream CA, and that the refusal names that one
func requireStaleCrl(t *testing.T, err error, number int64, issued xdb.Time, msg string) {
	t.Helper()
	require.ErrorIs(t, err, db.ErrStaleCrlNumber, msg)
	var stale *db.StaleCrlError
	require.ErrorAs(t, err, &stale, msg)
	assert.Equal(t, number, stale.CrlNumber, msg)
	assert.WithinDuration(t, issued.UTC(), stale.ThisUpdate.UTC(), time.Millisecond, msg)
}

// Test_UpstreamIssuers covers the rows orgs have of the CAs above their
// issuers: an org has one row of an upstream CA, orgs under the same CA
// have a row each with the same certificate, and a key identifier is either
// the one of an issuer with its key or the one of an upstream CA
func Test_UpstreamIssuers(t *testing.T) {
	_, orgA := setupOwnerAndOrg(t, "Test_UpstreamIssuers A")
	_, orgB := setupOwnerAndOrg(t, "Test_UpstreamIssuers B")

	root := testutils.NewTestCA(t, "Upstream Root", nil)
	l1 := testutils.NewTestCA(t, "Upstream L1", root)

	res, err := provider.RegisterUpstreamIssuers(ctx, nil)
	require.NoError(t, err)
	assert.Empty(t, res)

	// only External rows without a key are upstream CAs
	active := newUpstreamIssuer(orgA.ID, l1)
	active.Status = pb.IssuerStatus_Active
	_, err = provider.RegisterUpstreamIssuers(ctx, []*model.Issuer{active})
	assert.EqualError(t, err, "invalid issuer status: an upstream CA is External")
	withKey := newUpstreamIssuer(orgA.ID, l1)
	withKey.KeyProvider = testKeyProvider
	_, err = provider.RegisterUpstreamIssuers(ctx, []*model.Issuer{withKey})
	assert.EqualError(t, err, "invalid key: an upstream CA has no key in the deployment")
	_, err = provider.RegisterIssuer(ctx, newUpstreamIssuer(orgA.ID, l1), nil)
	assert.ErrorContains(t, err, "upstream CA", "an External row is not registered as an issuer with a key")
	_, err = provider.GetOrgIssuerBySKID(ctx, orgA.ID.UInt64(), newUpstreamIssuer(orgA.ID, l1).Skid)
	assert.ErrorContains(t, err, "record not found", "nothing was stored")

	rowsA := registerUpstream(t, orgA.ID, l1, root)
	require.Len(t, rowsA, 2)
	l1A, rootA := upstreamRow(t, rowsA, l1), upstreamRow(t, rowsA, root)
	assert.Equal(t, pb.IssuerStatus_External, l1A.Status)
	assert.Equal(t, pb.AuthorityType_Intermediate, l1A.Type)
	assert.Equal(t, pb.AuthorityType_Root, rootA.Type)
	assert.Equal(t, orgA.ID.UInt64(), l1A.OrgID.UInt64())
	assert.True(t, l1A.ProjectID.IsZero(), "an upstream CA is org-wide")
	assert.Empty(t, l1A.KeyProvider)
	assert.Empty(t, l1A.KeyID)
	assert.Equal(t, testutils.CertPEM(l1.Cert), l1A.Pem)
	assert.Equal(t, rootA.Skid, l1A.Ikid)
	assert.True(t, l1A.CrlSign)
	assert.EqualValues(t, 0, l1A.CrlNumber)

	// the org has the rows: nothing is inserted again
	again, err := provider.RegisterUpstreamIssuers(ctx, []*model.Issuer{
		newUpstreamIssuer(orgA.ID, l1),
		newUpstreamIssuer(orgA.ID, root),
	})
	require.NoError(t, err)
	assert.Empty(t, again)

	// another org under the same CAs has rows of its own
	rowsB := registerUpstream(t, orgB.ID, root, l1)
	require.Len(t, rowsB, 2)
	l1B := upstreamRow(t, rowsB, l1)
	assert.NotEqual(t, l1A.ID.UInt64(), l1B.ID.UInt64())
	assert.Equal(t, orgB.ID.UInt64(), l1B.OrgID.UInt64())
	assert.Equal(t, l1A.Sha256, l1B.Sha256)

	got, err := provider.GetOrgIssuerBySKID(ctx, orgA.ID.UInt64(), l1A.Skid)
	require.NoError(t, err)
	assert.Equal(t, l1A.ID.UInt64(), got.ID.UInt64())
	got, err = provider.GetOrgIssuerBySKID(ctx, orgB.ID.UInt64(), l1A.Skid)
	require.NoError(t, err)
	assert.Equal(t, l1B.ID.UInt64(), got.ID.UInt64())
	_, err = provider.GetOrgIssuerBySKID(ctx, orgB.ID.UInt64()+1, l1A.Skid)
	assert.ErrorContains(t, err, "record not found: issuer: "+l1A.Skid)
	_, err = provider.GetOrgIssuerBySKID(ctx, 0, l1A.Skid)
	assert.Error(t, err, "a tenant query names its org")
	// without an org, the oldest row answers: the certificate is the same
	got, err = provider.GetIssuerBySKID(ctx, l1A.Skid)
	require.NoError(t, err)
	assert.Equal(t, l1A.ID.UInt64(), got.ID.UInt64())

	// one certificate for a key identifier: a renewed certificate of the
	// upstream CA is refused, with everything of its batch
	renewed := l1.Renew(t)
	other := testutils.NewTestCA(t, "Upstream Other", root)
	otherSkid := newUpstreamIssuer(orgB.ID, other).Skid
	for _, orgID := range []xdb.ID{orgA.ID, orgB.ID} {
		_, err = provider.RegisterUpstreamIssuers(ctx, []*model.Issuer{
			newUpstreamIssuer(orgID, other),
			newUpstreamIssuer(orgID, renewed),
		})
		assert.ErrorIs(t, err, db.ErrUpstreamCertificate)
		_, err = provider.GetOrgIssuerBySKID(ctx, orgID.UInt64(), otherSkid)
		assert.ErrorContains(t, err, "record not found", "the batch is one transaction")
	}
	got, err = provider.GetOrgIssuerBySKID(ctx, orgB.ID.UInt64(), l1A.Skid)
	require.NoError(t, err)
	assert.Equal(t, l1B.Sha256, got.Sha256, "the registered certificate stays")

	// an issuer with its key in the deployment answers for its key
	// identifier: no org has it as an upstream CA
	held := testutils.NewTestCA(t, "Held L1", root)
	holder := registerIssuer(t, newTestIssuer(orgA.ID, xdb.ID(0), "held_l1", held, pb.AuthorityType_Intermediate, xdb.ID(0)))
	skipped := registerUpstream(t, orgB.ID, held)
	assert.Empty(t, skipped)
	_, err = provider.GetOrgIssuerBySKID(ctx, orgB.ID.UInt64(), holder.Skid)
	assert.ErrorContains(t, err, "record not found")
	got, err = provider.GetIssuerBySKID(ctx, holder.Skid)
	require.NoError(t, err)
	assert.Equal(t, holder.ID.UInt64(), got.ID.UInt64())

	// and the key of an upstream CA is not registered in the deployment
	_, err = provider.RegisterIssuer(ctx, newTestIssuer(orgB.ID, xdb.ID(0), "l1_online", l1, pb.AuthorityType_Intermediate, xdb.ID(0)), nil)
	assert.ErrorIs(t, err, db.ErrIssuerKeyConflict)
	sub := testutils.NewTestCA(t, "Pending Under Upstream", l1)
	pending := registerIssuer(t, &model.Issuer{
		OrgID:       orgB.ID,
		Label:       "pending_sub",
		Type:        pb.AuthorityType_Issuing,
		Status:      pb.IssuerStatus_Pending,
		Skid:        newUpstreamIssuer(orgB.ID, sub).Skid,
		SpkiSha256:  keyDigest(sub),
		Subject:     "CN=Pending Under Upstream,O=trustyca tests",
		KeyProvider: testKeyProvider,
		KeyID:       "trustyca/" + orgB.ID.String() + "/0/pending_sub",
		CsrPem:      "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n",
	})
	// a certificate that gives the pending issuer the key identifier of the
	// upstream CA
	act := *pending
	act.SetCertificate(sub.Cert, testutils.CertPEM(sub.Cert), sub.ChainPEM(), testutils.CertPEM(root.Cert))
	act.Skid = l1A.Skid
	_, err = provider.ActivateIssuer(ctx, &act)
	assert.ErrorIs(t, err, db.ErrIssuerKeyConflict)
	stored, err := provider.GetIssuer(ctx, pending.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Pending, stored.Status)
}

// Test_UpstreamIssuer_Delete covers the removal of the row an org has of an
// upstream CA: it stays while an issuer of the org is under it, and the CRL
// the deployment serves stays while another org has the upstream CA
func Test_UpstreamIssuer_Delete(t *testing.T) {
	_, orgA := setupOwnerAndOrg(t, "Test_UpstreamIssuer_Delete A")
	_, orgB := setupOwnerAndOrg(t, "Test_UpstreamIssuer_Delete B")

	root := testutils.NewTestCA(t, "Upstream Delete Root", nil)
	l1 := testutils.NewTestCA(t, "Upstream Delete L1", root)
	l2 := testutils.NewTestCA(t, "Upstream Delete L2", l1)

	rowsA := registerUpstream(t, orgA.ID, l1, root)
	rowsB := registerUpstream(t, orgB.ID, l1, root)
	l1A, rootA := upstreamRow(t, rowsA, l1), upstreamRow(t, rowsA, root)
	l1B, rootB := upstreamRow(t, rowsB, l1), upstreamRow(t, rowsB, root)
	issuing := registerIssuer(t, newTestIssuer(orgA.ID, xdb.ID(0), "delete_l2", l2, pb.AuthorityType_Issuing, xdb.ID(0)))

	crl, err := provider.ImportCrl(ctx, newUpstreamCrl(l1A, 3, xdb.Now(), "crl-l1-3"))
	require.NoError(t, err)
	assert.Equal(t, l1A.ID.UInt64(), crl.IssuerID.UInt64())

	_, err = provider.DeleteUpstreamIssuer(ctx, 0, l1A.ID.UInt64())
	assert.Error(t, err, "a tenant query names its org")
	_, err = provider.DeleteUpstreamIssuer(ctx, orgB.ID.UInt64(), l1A.ID.UInt64())
	assert.ErrorContains(t, err, "record not found", "the row of another org")
	_, err = provider.DeleteUpstreamIssuer(ctx, orgA.ID.UInt64(), issuing.ID.UInt64())
	assert.ErrorContains(t, err, "record not found", "an issuer with a key is not an upstream CA")

	// the issuing CA of the org is under L1, and L1 under the root
	_, err = provider.DeleteUpstreamIssuer(ctx, orgA.ID.UInt64(), l1A.ID.UInt64())
	assert.ErrorIs(t, err, db.ErrIssuerInUse)
	_, err = provider.DeleteUpstreamIssuer(ctx, orgA.ID.UInt64(), rootA.ID.UInt64())
	assert.ErrorIs(t, err, db.ErrIssuerInUse)
	// org B has no issuer under L1, but its root is still under L1's row
	_, err = provider.DeleteUpstreamIssuer(ctx, orgB.ID.UInt64(), rootB.ID.UInt64())
	assert.ErrorIs(t, err, db.ErrIssuerInUse)

	// an archived issuer still answers for its certificates
	_, err = provider.UpdateIssuer(ctx, &query.UpdateIssuerRequest{ID: issuing.ID.UInt64(), OrgID: orgA.ID.UInt64(), Status: pb.IssuerStatus_Archived})
	require.NoError(t, err)
	_, err = provider.DeleteUpstreamIssuer(ctx, orgA.ID.UInt64(), l1A.ID.UInt64())
	assert.ErrorIs(t, err, db.ErrIssuerInUse)
	_, err = provider.UpdateIssuer(ctx, &query.UpdateIssuerRequest{ID: issuing.ID.UInt64(), OrgID: orgA.ID.UInt64(), Status: pb.IssuerStatus_Destroyed})
	require.NoError(t, err)

	// org A leaves: the CRL goes to the row of org B, which is still served
	deleted, err := provider.DeleteUpstreamIssuer(ctx, orgA.ID.UInt64(), l1A.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, l1A.ID.UInt64(), deleted.ID.UInt64())
	_, err = provider.GetIssuer(ctx, l1A.ID.UInt64())
	assert.ErrorContains(t, err, "record not found")
	moved, err := provider.GetCrl(ctx, l1A.Skid)
	require.NoError(t, err)
	assert.Equal(t, crl.ID.UInt64(), moved.ID.UInt64())
	assert.Equal(t, l1B.ID.UInt64(), moved.IssuerID.UInt64())
	assert.Equal(t, orgB.ID.UInt64(), moved.OrgID.UInt64())
	assert.Equal(t, "crl-l1-3", moved.Pem)
	got, err := provider.GetIssuerBySKID(ctx, l1A.Skid)
	require.NoError(t, err)
	assert.Equal(t, l1B.ID.UInt64(), got.ID.UInt64(), "the certificate of the upstream CA is still found")

	_, err = provider.DeleteUpstreamIssuer(ctx, orgA.ID.UInt64(), l1A.ID.UInt64())
	assert.ErrorContains(t, err, "record not found", "the row is gone")
	_, err = provider.DeleteUpstreamIssuer(ctx, orgA.ID.UInt64(), rootA.ID.UInt64())
	require.NoError(t, err, "nothing of the org is under the root any more")

	// the last org leaves: the CRL goes with the row
	_, err = provider.DeleteUpstreamIssuer(ctx, orgB.ID.UInt64(), l1B.ID.UInt64())
	require.NoError(t, err)
	_, err = provider.GetCrl(ctx, l1A.Skid)
	assert.ErrorContains(t, err, "record not found")
	_, err = provider.GetIssuerBySKID(ctx, l1A.Skid)
	assert.ErrorContains(t, err, "record not found")
}

// Test_UpstreamIssuer_Delete_Chain covers what holds an upstream CA in
// place when the key identifiers do not say it: an issuer whose certificate
// names no authority key, and one whose parent has no row, are under the
// CAs of their chains
func Test_UpstreamIssuer_Delete_Chain(t *testing.T) {
	_, org := setupOwnerAndOrg(t, "Test_UpstreamIssuer_Delete_Chain")

	root := testutils.NewTestCA(t, "Upstream Chain Root", nil)
	l1 := testutils.NewTestCA(t, "Upstream Chain L1", root)
	l2 := testutils.NewTestCA(t, "Upstream Chain L2", l1)
	issuing := testutils.NewTestCA(t, "Upstream Chain Issuing", l2)

	// the org has the rows of the root and of L1, and none of L2
	rows := registerUpstream(t, org.ID, l1, root)
	l1Row, rootRow := upstreamRow(t, rows, l1), upstreamRow(t, rows, root)

	// under L2, which has no row: no row names L1 or the root by its IKID
	// but the row of L1 itself
	m := newTestIssuer(org.ID, xdb.ID(0), "chain_issuing", issuing, pb.AuthorityType_Issuing, xdb.ID(0))
	require.NotEqual(t, l1Row.Skid, m.Ikid)
	require.Contains(t, m.ChainPem, l1Row.Pem)
	deep := registerIssuer(t, m)
	_, err := provider.DeleteUpstreamIssuer(ctx, org.ID.UInt64(), l1Row.ID.UInt64())
	assert.ErrorIs(t, err, db.ErrIssuerInUse, "the chain of the issuer has the certificate")
	_, err = provider.DeleteUpstreamIssuer(ctx, org.ID.UInt64(), rootRow.ID.UInt64())
	assert.ErrorIs(t, err, db.ErrIssuerInUse)
	_, err = provider.DeleteIssuer(ctx, deep.OrgID.UInt64(), deep.ID.UInt64())
	require.NoError(t, err)

	// directly under L1, with a certificate that names no authority key
	direct := testutils.NewTestCA(t, "Upstream Chain Direct", l1)
	m = newTestIssuer(org.ID, xdb.ID(0), "chain_direct", direct, pb.AuthorityType_Issuing, xdb.ID(0))
	m.Ikid = ""
	noAKID := registerIssuer(t, m)
	_, err = provider.DeleteUpstreamIssuer(ctx, org.ID.UInt64(), l1Row.ID.UInt64())
	assert.ErrorIs(t, err, db.ErrIssuerInUse)

	// a destroyed issuer answers for nothing: the rows may go, L1 first
	_, err = provider.UpdateIssuer(ctx, &query.UpdateIssuerRequest{ID: noAKID.ID.UInt64(), OrgID: org.ID.UInt64(), Status: pb.IssuerStatus_Archived})
	require.NoError(t, err)
	_, err = provider.DeleteUpstreamIssuer(ctx, org.ID.UInt64(), l1Row.ID.UInt64())
	assert.ErrorIs(t, err, db.ErrIssuerInUse, "an archived issuer still answers for its certificates")
	_, err = provider.UpdateIssuer(ctx, &query.UpdateIssuerRequest{ID: noAKID.ID.UInt64(), OrgID: org.ID.UInt64(), Status: pb.IssuerStatus_Destroyed})
	require.NoError(t, err)
	_, err = provider.DeleteUpstreamIssuer(ctx, org.ID.UInt64(), rootRow.ID.UInt64())
	assert.ErrorIs(t, err, db.ErrIssuerInUse, "the row of L1 is under the root")
	_, err = provider.DeleteUpstreamIssuer(ctx, org.ID.UInt64(), l1Row.ID.UInt64())
	require.NoError(t, err)
	_, err = provider.DeleteUpstreamIssuer(ctx, org.ID.UInt64(), rootRow.ID.UInt64())
	require.NoError(t, err)
}

// Test_UpstreamIssuers_Race covers two orgs that register, at the same
// time, different certificates for the key of one upstream CA: the
// deployment has one certificate for a key identifier, so one of them is
// stored and the other is refused, whichever comes first
func Test_UpstreamIssuers_Race(t *testing.T) {
	_, orgA := setupOwnerAndOrg(t, "Test_UpstreamIssuers_Race A")
	_, orgB := setupOwnerAndOrg(t, "Test_UpstreamIssuers_Race B")

	const rounds = 8
	root := testutils.NewTestCA(t, "Upstream Race Root", nil)
	for range rounds {
		l1 := testutils.NewTestCA(t, "Upstream Race L1", root)
		rows := []*model.Issuer{
			newUpstreamIssuer(orgA.ID, l1),
			newUpstreamIssuer(orgB.ID, l1.Renew(t)),
		}
		require.Equal(t, rows[0].Skid, rows[1].Skid)
		require.NotEqual(t, rows[0].Sha256, rows[1].Sha256)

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

		got, err := provider.GetIssuerBySKID(ctx, rows[0].Skid)
		require.NoError(t, err)
		assert.Equal(t, rows[won].Sha256, got.Sha256, "one certificate for the key identifier")
		_, err = provider.GetOrgIssuerBySKID(ctx, rows[lost].OrgID.UInt64(), rows[0].Skid)
		assert.ErrorContains(t, err, "record not found")
	}
}

// Test_Upstream_ImportCrl covers the CRL of an upstream CA: one row for
// the key identifier whichever org imports it, which only moves forward,
// with its number on the row every org has of the CA
func Test_Upstream_ImportCrl(t *testing.T) {
	_, orgA := setupOwnerAndOrg(t, "Test_Upstream_ImportCrl A")
	_, orgB := setupOwnerAndOrg(t, "Test_Upstream_ImportCrl B")
	_, orgC := setupOwnerAndOrg(t, "Test_Upstream_ImportCrl C")

	root := testutils.NewTestCA(t, "Upstream CRL Root", nil)
	l1 := testutils.NewTestCA(t, "Upstream CRL L1", root)
	l2 := testutils.NewTestCA(t, "Upstream CRL L2", l1)

	l1A := upstreamRow(t, registerUpstream(t, orgA.ID, l1, root), l1)
	rowsB := registerUpstream(t, orgB.ID, l1, root)
	l1B, rootB := upstreamRow(t, rowsB, l1), upstreamRow(t, rowsB, root)
	issuing := registerIssuer(t, newTestIssuer(orgA.ID, xdb.ID(0), "crl_l2", l2, pb.AuthorityType_Issuing, xdb.ID(0)))
	now := xdb.Now()

	_, err := provider.ImportCrl(ctx, &model.Crl{})
	assert.EqualError(t, err, "invalid issuer ID")
	noIkid := newUpstreamCrl(l1A, 1, now, "crl")
	noIkid.Ikid = ""
	_, err = provider.ImportCrl(ctx, noIkid)
	assert.EqualError(t, err, "invalid ikid: required")
	noOrg := newUpstreamCrl(l1A, 1, now, "crl")
	noOrg.OrgID = xdb.ID(0)
	_, err = provider.ImportCrl(ctx, noOrg)
	assert.Error(t, err, "a tenant query names its org")

	// the issuer is the row the importing org has of the upstream CA
	foreign := newUpstreamCrl(l1A, 1, now, "crl")
	foreign.OrgID = orgB.ID
	_, err = provider.ImportCrl(ctx, foreign)
	assert.ErrorContains(t, err, "record not found: issuer: "+l1A.ID.String())
	withKey := newUpstreamCrl(issuing, 1, now, "crl")
	_, err = provider.ImportCrl(ctx, withKey)
	assert.ErrorContains(t, err, "record not found", "the CRL of an issuer with its key is published")
	mismatch := newUpstreamCrl(l1B, 1, now, "crl")
	mismatch.Ikid = rootB.Skid
	_, err = provider.ImportCrl(ctx, mismatch)
	assert.ErrorContains(t, err, "does not match issuer")
	invalid := newUpstreamCrl(l1A, 0, now, "crl")
	_, err = provider.ImportCrl(ctx, invalid)
	assert.EqualError(t, err, "invalid crl number: must be positive")
	_, err = provider.GetCrl(ctx, l1A.Skid)
	assert.ErrorContains(t, err, "record not found", "nothing was stored")

	// the first CRL: a number of the upstream CA, not of the deployment
	m := newUpstreamCrl(l1A, 5, now, "crl-5")
	m.ProjectID = xdb.NewID(42)
	m.Issuer = "CN=Someone Else"
	crl5, err := provider.ImportCrl(ctx, m)
	require.NoError(t, err)
	assert.EqualValues(t, 5, crl5.CrlNumber)
	assert.Equal(t, l1A.Skid, crl5.Ikid)
	assert.Equal(t, l1A.ID.UInt64(), crl5.IssuerID.UInt64())
	assert.Equal(t, orgA.ID.UInt64(), crl5.OrgID.UInt64())
	assert.True(t, crl5.ProjectID.IsZero(), "the tenancy comes from the issuer row")
	assert.Equal(t, l1A.Subject, crl5.Issuer, "and so does the issuer name")
	assert.Equal(t, "crl-5", crl5.Pem)
	for _, row := range []*model.Issuer{l1A, l1B} {
		got, err := provider.GetIssuer(ctx, row.ID.UInt64())
		require.NoError(t, err)
		assert.EqualValues(t, 5, got.CrlNumber, "every org's row records the number")
		assert.Equal(t, row.UpdatedAt.UnixMilli(), got.UpdatedAt.UnixMilli(), "importing does not touch updated_at")
	}
	got, err := provider.GetIssuer(ctx, rootB.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, 0, got.CrlNumber, "the CRL of another upstream CA is not touched")

	// another org imports the next one: the row of the deployment is kept
	later := now.Add(time.Hour)
	crl7, err := provider.ImportCrl(ctx, newUpstreamCrl(l1B, 7, later, "crl-7"))
	require.NoError(t, err)
	assert.Equal(t, crl5.ID.UInt64(), crl7.ID.UInt64())
	assert.Equal(t, l1A.ID.UInt64(), crl7.IssuerID.UInt64(), "the first org keeps the row")
	assert.Equal(t, orgA.ID.UInt64(), crl7.OrgID.UInt64())
	assert.EqualValues(t, 7, crl7.CrlNumber)
	assert.Equal(t, "crl-7", crl7.Pem)
	assert.Equal(t, later.UnixMilli(), crl7.ThisUpdate.UnixMilli())
	for _, row := range []*model.Issuer{l1A, l1B} {
		got, err := provider.GetIssuer(ctx, row.ID.UInt64())
		require.NoError(t, err)
		assert.EqualValues(t, 7, got.CrlNumber)
	}

	// the CRL only moves forward, by its number and by its time
	for name, stale := range map[string]*model.Crl{
		"the same number":  newUpstreamCrl(l1A, 7, later.Add(time.Hour), "crl-stale"),
		"a lower number":   newUpstreamCrl(l1B, 6, later.Add(time.Hour), "crl-stale"),
		"an older CRL":     newUpstreamCrl(l1A, 8, now, "crl-stale"),
		"of the other org": newUpstreamCrl(l1B, 8, later.Add(-time.Minute), "crl-stale"),
	} {
		_, err = provider.ImportCrl(ctx, stale)
		requireStaleCrl(t, err, 7, later, name)
	}
	stored, err := provider.GetCrl(ctx, l1A.Skid)
	require.NoError(t, err)
	assert.Equal(t, "crl-7", stored.Pem)
	assert.EqualValues(t, 7, stored.CrlNumber)

	// an org that comes under the upstream CA later has the number at once
	l1C := upstreamRow(t, registerUpstream(t, orgC.ID, l1), l1)
	assert.EqualValues(t, 7, l1C.CrlNumber)
	// issued at the same time with a greater number: accepted
	crl9, err := provider.ImportCrl(ctx, newUpstreamCrl(l1C, 9, later, "crl-9"))
	require.NoError(t, err)
	assert.Equal(t, crl5.ID.UInt64(), crl9.ID.UInt64())
	assert.EqualValues(t, 9, crl9.CrlNumber)
}

// Test_Upstream_ImportCrl_LastRow covers the CRL of an upstream CA after the
// last org removed its row: the CRL is gone, but the deployment remembers
// its number and its time, so an org that comes under the CA again cannot
// bring back an older CRL, one from before a revocation
func Test_Upstream_ImportCrl_LastRow(t *testing.T) {
	_, orgA := setupOwnerAndOrg(t, "Test_Upstream_ImportCrl_LastRow A")
	_, orgB := setupOwnerAndOrg(t, "Test_Upstream_ImportCrl_LastRow B")

	root := testutils.NewTestCA(t, "Upstream Last CRL Root", nil)
	other := testutils.NewTestCA(t, "Upstream Last CRL Other", nil)

	rowA := upstreamRow(t, registerUpstream(t, orgA.ID, root), root)
	issued := xdb.Now()
	_, err := provider.ImportCrl(ctx, newUpstreamCrl(rowA, 5, issued.Add(-time.Hour), "crl-5"))
	require.NoError(t, err)
	_, err = provider.ImportCrl(ctx, newUpstreamCrl(rowA, 7, issued, "crl-7"))
	require.NoError(t, err)

	_, err = provider.DeleteUpstreamIssuer(ctx, orgA.ID.UInt64(), rowA.ID.UInt64())
	require.NoError(t, err)
	_, err = provider.GetCrl(ctx, rowA.Skid)
	require.ErrorContains(t, err, "record not found", "nothing is served without a row")

	// another org comes under the CA: no CRL is served until it imports one
	rowB := upstreamRow(t, registerUpstream(t, orgB.ID, root), root)
	assert.EqualValues(t, 0, rowB.CrlNumber)
	for name, stale := range map[string]*model.Crl{
		"an older CRL":                    newUpstreamCrl(rowB, 5, issued.Add(-time.Hour), "crl-stale"),
		"a lower number, issued later":    newUpstreamCrl(rowB, 6, issued.Add(time.Hour), "crl-stale"),
		"a greater number, issued before": newUpstreamCrl(rowB, 8, issued.Add(-time.Minute), "crl-stale"),
		"the last number, issued later":   newUpstreamCrl(rowB, 7, issued.Add(time.Minute), "crl-stale"),
		"another list as the last one":    newUpstreamCrl(rowB, 7, issued, "crl-stale"),
	} {
		_, err = provider.ImportCrl(ctx, stale)
		requireStaleCrl(t, err, 7, issued, name)
	}
	_, err = provider.GetCrl(ctx, rowB.Skid)
	assert.ErrorContains(t, err, "record not found", "nothing was stored")

	// the CRL of another upstream CA has a number of its own
	rowOther := upstreamRow(t, registerUpstream(t, orgB.ID, other), other)
	_, err = provider.ImportCrl(ctx, newUpstreamCrl(rowOther, 1, issued.Add(-time.Hour), "crl-other"))
	require.NoError(t, err)

	// the last CRL itself comes back: it may be the current one of the CA
	crl7, err := provider.ImportCrl(ctx, newUpstreamCrl(rowB, 7, issued, "crl-7"))
	require.NoError(t, err)
	assert.EqualValues(t, 7, crl7.CrlNumber)
	assert.Equal(t, rowB.ID.UInt64(), crl7.IssuerID.UInt64())
	// and once it is served, only a newer one is taken
	_, err = provider.ImportCrl(ctx, newUpstreamCrl(rowB, 7, issued, "crl-7"))
	assert.ErrorIs(t, err, db.ErrStaleCrlNumber)

	// a refused import does not move the mark, a stored one does
	_, err = provider.ImportCrl(ctx, newUpstreamCrl(rowB, 8, issued.Add(time.Minute), "crl-8"))
	require.NoError(t, err)
	_, err = provider.DeleteUpstreamIssuer(ctx, orgB.ID.UInt64(), rowB.ID.UInt64())
	require.NoError(t, err)
	rowA = upstreamRow(t, registerUpstream(t, orgA.ID, root), root)
	_, err = provider.ImportCrl(ctx, newUpstreamCrl(rowA, 7, issued, "crl-stale"))
	assert.ErrorIs(t, err, db.ErrStaleCrlNumber)
	crl9, err := provider.ImportCrl(ctx, newUpstreamCrl(rowA, 9, issued.Add(time.Hour), "crl-9"))
	require.NoError(t, err)
	assert.EqualValues(t, 9, crl9.CrlNumber)
}

// Test_Upstream_FormerKey covers the key of an upstream CA after the last org
// removed its row: once a CRL of it was imported, the key is not taken into
// the deployment, which would publish a CRL that starts again at the address
// of the imported one, without what that one revoked
func Test_Upstream_FormerKey(t *testing.T) {
	_, orgA := setupOwnerAndOrg(t, "Test_Upstream_FormerKey A")
	_, orgB := setupOwnerAndOrg(t, "Test_Upstream_FormerKey B")

	root := testutils.NewTestCA(t, "Former Upstream Root", nil)
	l1 := testutils.NewTestCA(t, "Former Upstream L1", root)
	noCrl := testutils.NewTestCA(t, "Former Upstream Without CRL", root)

	rows := registerUpstream(t, orgA.ID, l1, noCrl)
	row := upstreamRow(t, rows, l1)
	_, err := provider.ImportCrl(ctx, newUpstreamCrl(row, 5, xdb.Now(), "crl-5"))
	require.NoError(t, err)
	for _, r := range rows {
		_, err = provider.DeleteUpstreamIssuer(ctx, orgA.ID.UInt64(), r.ID.UInt64())
		require.NoError(t, err)
	}

	// whichever org brings the key
	for _, orgID := range []xdb.ID{orgA.ID, orgB.ID} {
		_, err = provider.RegisterIssuer(ctx, newTestIssuer(orgID, xdb.ID(0), "former_l1", l1, pb.AuthorityType_Intermediate, xdb.ID(0)), nil)
		require.ErrorIs(t, err, db.ErrFormerUpstream)
	}

	// The pending row and the external CA derive different identifiers
	// from the same key. Activation must check the certificate's identifier.
	pendingSkid, err := ca.SubjectKeyID(l1.Key.Public())
	require.NoError(t, err)
	require.NotEqual(t, row.Skid, pendingSkid)
	der, err := x509.CreateCertificateRequest(rand.Reader, &x509.CertificateRequest{
		Subject: l1.Cert.Subject,
	}, l1.Key)
	require.NoError(t, err)
	pending := registerIssuer(t, &model.Issuer{
		OrgID:       orgB.ID,
		Label:       "pending_former",
		Type:        pb.AuthorityType_Intermediate,
		Status:      pb.IssuerStatus_Pending,
		Skid:        pendingSkid,
		SpkiSha256:  keyDigest(l1),
		Subject:     l1.Cert.Subject.String(),
		KeyProvider: testKeyProvider,
		KeyID:       "trustyca/" + orgB.ID.String() + "/0/pending_former",
		CsrPem:      string(pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE REQUEST", Bytes: der})),
	})
	crt := root.SignCA(t, pending.CsrPem)
	act := *pending
	act.SetCertificate(crt, testutils.CertPEM(crt), "", testutils.CertPEM(root.Cert))
	require.Equal(t, row.Skid, act.Skid)
	_, err = provider.ActivateIssuer(ctx, &act)
	require.ErrorIs(t, err, db.ErrFormerUpstream)
	stored, err := provider.GetIssuer(ctx, pending.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Pending, stored.Status)
	assert.Equal(t, pendingSkid, stored.Skid)
	assert.Equal(t, pending.CsrPem, stored.CsrPem)
	_, err = provider.GetIssuerBySKID(ctx, row.Skid)
	assert.ErrorContains(t, err, "record not found", "nothing was stored")

	// the pending issuer has the key, under another identifier: no org has
	// it as an upstream CA meanwhile
	assert.Empty(t, registerUpstream(t, orgA.ID, l1))
	_, err = provider.DeletePendingIssuer(ctx, orgB.ID.UInt64(), pending.ID.UInt64())
	require.NoError(t, err)

	// while an org has the CA again, the refusal is the one of an upstream CA
	again := upstreamRow(t, registerUpstream(t, orgA.ID, l1), l1)
	_, err = provider.RegisterIssuer(ctx, newTestIssuer(orgB.ID, xdb.ID(0), "former_l1", l1, pb.AuthorityType_Intermediate, xdb.ID(0)), nil)
	require.ErrorIs(t, err, db.ErrIssuerKeyConflict)
	assert.EqualValues(t, 0, again.CrlNumber)

	// a CA whose CRL was never imported has none to continue
	registerIssuer(t, newTestIssuer(orgB.ID, xdb.ID(0), "former_no_crl", noCrl, pb.AuthorityType_Intermediate, xdb.ID(0)))
}

// Test_ListSignedIssuers covers the issuers a CRL of an upstream CA lists:
// the ones of every org whose certificates name the CA, by serial number
func Test_ListSignedIssuers(t *testing.T) {
	_, orgA := setupOwnerAndOrg(t, "Test_ListSignedIssuers A")
	_, orgB := setupOwnerAndOrg(t, "Test_ListSignedIssuers B")
	_, orgC := setupOwnerAndOrg(t, "Test_ListSignedIssuers C")

	root := testutils.NewTestCA(t, "Serial Upstream Root", nil)
	l1 := testutils.NewTestCA(t, "Serial Upstream L1", root)
	other := testutils.NewTestCA(t, "Serial Upstream Other", root)
	subA := testutils.NewTestCA(t, "Serial Issuing A", l1)
	subB := testutils.NewTestCA(t, "Serial Issuing B", l1)
	subOld := testutils.NewTestCA(t, "Serial Issuing Old", l1)
	subOther := testutils.NewTestCA(t, "Serial Issuing Other", other)

	a := registerIssuer(t, newTestIssuer(orgA.ID, xdb.ID(0), "serial_a", subA, pb.AuthorityType_Issuing, xdb.ID(0)))
	b := registerIssuer(t, newTestIssuer(orgB.ID, xdb.ID(0), "serial_b", subB, pb.AuthorityType_Issuing, xdb.ID(0)))
	archived := newTestIssuer(orgB.ID, xdb.ID(0), "serial_old", subOld, pb.AuthorityType_Issuing, xdb.ID(0))
	archived.Status = pb.IssuerStatus_Archived
	archived = registerIssuer(t, archived)
	o := registerIssuer(t, newTestIssuer(orgB.ID, xdb.ID(0), "serial_other", subOther, pb.AuthorityType_Issuing, xdb.ID(0)))
	// each org has its own row of an upstream CA, with one serial number
	var upstream []uint64
	for _, orgID := range []xdb.ID{orgA.ID, orgB.ID, orgC.ID} {
		upstream = append(upstream, upstreamRow(t, registerUpstream(t, orgID, l1), l1).ID.UInt64())
	}

	// list reads every page of one row
	list := func(issuer string, serials ...string) (rows []*model.SignedIssuer, pages int) {
		var cursor query.Cursor
		for {
			page, err := provider.ListSignedIssuers(ctx, &query.ListSignedIssuersRequest{
				Issuer:        issuer,
				SerialNumbers: serials,
				Statuses:      []pb.IssuerStatus_Enum{pb.IssuerStatus_Active, pb.IssuerStatus_External},
				CrlNumber:     1,
				Limit:         1,
				Cursor:        cursor,
			})
			require.NoError(t, err)
			require.LessOrEqual(t, len(page.Rows), 1)
			rows = append(rows, page.Rows...)
			pages++
			if !page.HasNextPage {
				return rows, pages
			}
			cursor, err = query.ParseCursor(page.Cursor)
			require.NoError(t, err)
		}
	}
	ids := func(rows []*model.SignedIssuer) []uint64 {
		res := []uint64{}
		for _, m := range rows {
			res = append(res, m.ID.UInt64())
		}
		return res
	}

	rows, _ := list(l1.Cert.Subject.String(), "1001", a.SerialNumber, b.SerialNumber, archived.SerialNumber, o.SerialNumber)
	assert.Equal(t, []uint64{b.ID.UInt64(), a.ID.UInt64()}, ids(rows), "not the archived one and not the one another CA signed")
	assert.Equal(t, orgB.ID.UInt64(), rows[0].OrgID.UInt64())
	assert.True(t, rows[0].ProjectID.IsZero())
	assert.Equal(t, "serial_b", rows[0].Label)
	assert.Equal(t, pb.IssuerStatus_Active, rows[0].Status)
	assert.Equal(t, b.SerialNumber, rows[0].SerialNumber)
	assert.Equal(t, b.Pem, rows[0].Pem)

	rows, pages := list(root.Cert.Subject.String(), l1.Cert.SerialNumber.String())
	assert.Equal(t, 3, pages)
	assert.ElementsMatch(t, upstream, ids(rows), "each row once")

	rows, _ = list(l1.Cert.Subject.String(), "1001")
	assert.Empty(t, rows)
	_, err := provider.ListSignedIssuers(ctx, &query.ListSignedIssuersRequest{Issuer: l1.Cert.Subject.String()})
	assert.EqualError(t, err, "serial numbers are required")
}

// Test_ReportRevokedIssuer covers the report of an issuer that the CA above
// it revoked: one event for a CRL number, whoever reports it, recorded with
// the number in one transaction, and none once the issuer is out of use
func Test_ReportRevokedIssuer(t *testing.T) {
	_, org := setupOwnerAndOrg(t, "Test_ReportRevokedIssuer")
	root := testutils.NewTestCA(t, "Report Upstream Root", nil)
	l1 := testutils.NewTestCA(t, "Report Upstream L1", root)
	sub := testutils.NewTestCA(t, "Report Issuing", l1)
	issuer := registerIssuer(t, newTestIssuer(org.ID, xdb.ID(0), "report", sub, pb.AuthorityType_Issuing, xdb.ID(0)))

	statuses := []pb.IssuerStatus_Enum{pb.IssuerStatus_Active, pb.IssuerStatus_External}
	event := func() *model.Event {
		return &model.Event{
			OrgID:  xdb.NewID(org.ID.UInt64()),
			Type:   pb.EventType_CertificateRevoked,
			Title:  "revoked",
			Source: xdb.NULLString("test"),
		}
	}
	upstream := upstreamRow(t, registerUpstream(t, org.ID, l1), l1)
	issued := time.Now()
	importCrl := func(number int64) query.StoredCrl {
		t.Helper()
		thisUpdate := xdb.UTC(issued.Add(time.Duration(number) * time.Second))
		res, err := provider.ImportCrl(ctx, newUpstreamCrl(upstream, number, thisUpdate, "crl "+strconv.FormatInt(number, 10)))
		require.NoError(t, err)
		return storedCrl(res)
	}
	report := func(crl query.StoredCrl) (bool, error) {
		return provider.ReportRevokedIssuer(ctx, &query.ReportRevokedIssuerRequest{
			IssuerID: issuer.ID.UInt64(),
			Crl:      crl,
			Statuses: statuses,
		}, event())
	}
	events := func() int {
		list, err := provider.ListEvents(ctx, &query.ListEventsRequest{
			OrgID: org.ID.UInt64(),
			Type:  pb.EventType_CertificateRevoked,
			Limit: xdb.DefaultPageSize,
		})
		require.NoError(t, err)
		return len(list.Rows)
	}
	listed := func(number int64) int {
		page, err := provider.ListSignedIssuers(ctx, &query.ListSignedIssuersRequest{
			Issuer:        l1.Cert.Subject.String(),
			SerialNumbers: []string{issuer.SerialNumber},
			Statuses:      statuses,
			CrlNumber:     number,
			Limit:         10,
		})
		require.NoError(t, err)
		return len(page.Rows)
	}

	// an event that is not written leaves the issuer to be reported
	crl3 := importCrl(3)
	bad := event()
	bad.OrgID = xdb.NewID(1)
	_, err := provider.ReportRevokedIssuer(ctx, &query.ReportRevokedIssuerRequest{
		IssuerID: issuer.ID.UInt64(),
		Crl:      crl3,
		Statuses: statuses,
	}, bad)
	require.ErrorContains(t, err, "unable to record event")
	assert.Equal(t, 1, listed(3))

	// of the callers that report one CRL at once, one records the event
	const callers = 8
	told := make([]bool, callers)
	errs := make([]error, callers)
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i := range callers {
		wg.Go(func() {
			<-start
			told[i], errs[i] = report(crl3)
		})
	}
	close(start)
	wg.Wait()
	count := 0
	for i := range callers {
		require.NoError(t, errs[i])
		if told[i] {
			count++
		}
	}
	assert.Equal(t, 1, count)
	assert.Equal(t, 1, events())
	assert.Zero(t, listed(2))
	assert.Zero(t, listed(3))
	assert.Equal(t, 1, listed(4), "a newer CRL reports it again")

	// a report that a newer CRL overtook tells nobody: the newer one can have
	// lifted the revocation
	_, err = provider.ExecContext(ctx, "DELETE FROM trustyca.revocation_report WHERE issuer_id = $1", issuer.ID.UInt64())
	require.NoError(t, err)
	crl4 := importCrl(4)
	ok, err := report(crl3)
	require.NoError(t, err)
	assert.False(t, ok, "an older CRL")
	assert.Equal(t, 1, events())
	ok, err = report(crl4)
	require.NoError(t, err)
	assert.True(t, ok)
	assert.Equal(t, 2, events())

	// an issuer that is archived after it was listed is not reported
	_, err = provider.UpdateIssuer(ctx, &query.UpdateIssuerRequest{
		ID:     issuer.ID.UInt64(),
		OrgID:  org.ID.UInt64(),
		Status: pb.IssuerStatus_Archived,
	})
	require.NoError(t, err)
	crl5 := importCrl(5)
	ok, err = report(crl5)
	require.NoError(t, err)
	assert.False(t, ok)
	assert.Equal(t, 2, events())

	_, err = provider.ReportRevokedIssuer(ctx, &query.ReportRevokedIssuerRequest{}, event())
	assert.EqualError(t, err, "issuer ID is required")
	_, err = provider.ReportRevokedIssuer(ctx, &query.ReportRevokedIssuerRequest{
		IssuerID: issuer.ID.UInt64(),
		Crl:      crl5,
		Statuses: statuses,
	}, nil)
	assert.EqualError(t, err, "event is required")

	// the report goes with the issuer
	n, err := provider.DeleteIssuer(ctx, org.ID.UInt64(), issuer.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, 1, n)
	var left int
	err = provider.QueryRowContext(ctx, "SELECT COUNT(*) FROM trustyca.revocation_report WHERE issuer_id = $1", issuer.ID.UInt64()).Scan(&left)
	require.NoError(t, err)
	assert.Zero(t, left)
}

// Test_Upstream_ImportCrl_Operation covers a CRL that is imported while an
// issuer comes under its CA: the import waits for the operation, which holds
// the key identifier once it registered the upstream CAs, new or not. So the
// operation reads the CRL that is current until it commits, and the import
// finds the issuer.
func Test_Upstream_ImportCrl_Operation(t *testing.T) {
	_, orgA := setupOwnerAndOrg(t, "Test_Upstream_ImportCrl_Operation A")
	root := testutils.NewTestCA(t, "Operation Root", nil)
	l1 := testutils.NewTestCA(t, "Operation L1", root)
	row := upstreamRow(t, registerUpstream(t, orgA.ID, l1), l1)

	done := make(chan error, 1)
	err := provider.WithAuthorityTx(ctx, orgA.ID.UInt64(), false, func(tx db.AuthorityTx) error {
		inserted, err := tx.RegisterUpstreamIssuers(ctx, []*model.Issuer{newUpstreamIssuer(orgA.ID, l1)})
		require.NoError(t, err)
		require.Empty(t, inserted, "the org has the row")

		go func() {
			_, err := provider.ImportCrl(ctx, newUpstreamCrl(row, 1, xdb.UTC(time.Now()), "crl 1"))
			done <- err
		}()
		require.Eventually(t, func() bool {
			var waiting int
			err := provider.QueryRowContext(ctx, "SELECT COUNT(*) FROM pg_locks WHERE locktype = 'advisory' AND NOT granted").Scan(&waiting)
			return err == nil && waiting > 0
		}, 10*time.Second, 5*time.Millisecond, "the import waits")
		crls, err := tx.GetCrls(ctx, []string{row.Skid})
		require.NoError(t, err)
		assert.Empty(t, crls)
		return nil
	})
	require.NoError(t, err)
	require.NoError(t, <-done)

	// the next operation reads it
	err = provider.WithAuthorityTx(ctx, orgA.ID.UInt64(), false, func(tx db.AuthorityTx) error {
		crls, err := tx.GetCrls(ctx, []string{row.Skid})
		require.NoError(t, err)
		require.Len(t, crls, 1)
		assert.EqualValues(t, 1, crls[0].CrlNumber)
		return nil
	})
	require.NoError(t, err)
}

// storedCrl names the import of a CRL
func storedCrl(m *model.Crl) query.StoredCrl {
	return query.StoredCrl{
		ID:        m.ID.UInt64(),
		Ikid:      m.Ikid,
		CrlNumber: m.CrlNumber,
	}
}

// Test_UnreportedCrls covers the CRLs whose report is not complete: from the
// import until the report ends, and again after the CRL is imported anew,
// whatever the report of an import that was replaced says
func Test_UnreportedCrls(t *testing.T) {
	_, org := setupOwnerAndOrg(t, "Test_UnreportedCrls")
	root := testutils.NewTestCA(t, "Unreported Root", nil)
	l1 := testutils.NewTestCA(t, "Unreported L1", root)
	registered := registerUpstream(t, org.ID, l1, root)
	rows := []*model.Issuer{upstreamRow(t, registered, l1), upstreamRow(t, registered, root)}

	// the CAs of the test whose CRLs are listed, read a CRL at a time: the
	// database has the CRLs of other tests too
	pending := func() []string {
		t.Helper()
		var res []string
		req := &query.ListUnreportedCrlsRequest{Limit: 1}
		for {
			page, err := provider.ListUnreportedCrls(ctx, req)
			require.NoError(t, err)
			for _, crl := range page.Rows {
				for _, row := range rows {
					if crl.Ikid == row.Skid {
						res = append(res, row.Subject)
					}
				}
			}
			if !page.HasNextPage {
				return res
			}
			req.Cursor, err = query.ParseCursor(page.Cursor)
			require.NoError(t, err)
		}
	}
	issued := time.Now()
	importCrl := func(row *model.Issuer, number int64) query.StoredCrl {
		t.Helper()
		thisUpdate := xdb.UTC(issued.Add(time.Duration(number) * time.Second))
		res, err := provider.ImportCrl(ctx, newUpstreamCrl(row, number, thisUpdate, "crl "+strconv.FormatInt(number, 10)))
		require.NoError(t, err)
		return storedCrl(res)
	}
	l1Name, rootName := rows[0].Subject, rows[1].Subject

	assert.Empty(t, pending(), "no CRL")
	first := importCrl(rows[0], 1)
	rootCrl := importCrl(rows[1], 1)
	assert.Equal(t, []string{rootName, l1Name}, pending(), "newest first")
	require.NoError(t, provider.SetCrlReported(ctx, rootCrl))
	assert.Equal(t, []string{l1Name}, pending())
	require.NoError(t, provider.SetCrlReported(ctx, first))
	assert.Empty(t, pending())

	second := importCrl(rows[0], 2)
	assert.Equal(t, []string{l1Name}, pending(), "a newer CRL")
	require.NoError(t, provider.SetCrlReported(ctx, first))
	assert.Equal(t, []string{l1Name}, pending(), "the report of the older CRL ends late")
	require.NoError(t, provider.SetCrlReported(ctx, second))
	assert.Empty(t, pending())

	// the org leaves the CA and comes back: an issuer could come under it
	// while no CRL was here to refuse it, so the same CRL is reported anew,
	// also when the report of the first import ends after the second one
	_, err := provider.DeleteUpstreamIssuer(ctx, org.ID.UInt64(), rows[0].ID.UInt64())
	require.NoError(t, err)
	rows[0] = upstreamRow(t, registerUpstream(t, org.ID, l1), l1)
	again := importCrl(rows[0], 2)
	assert.Equal(t, []string{l1Name}, pending(), "the same CRL")
	require.NoError(t, provider.SetCrlReported(ctx, second))
	assert.Equal(t, []string{l1Name}, pending(), "the report of the first import")
	require.NoError(t, provider.SetCrlReported(ctx, again))
	assert.Empty(t, pending())

	assert.EqualError(t, provider.SetCrlReported(ctx, query.StoredCrl{}), "crl ID is required")
}
