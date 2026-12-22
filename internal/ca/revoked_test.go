package ca_test

import (
	"context"
	"crypto/x509"
	"fmt"
	"math/big"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRevokedIssuers(t *testing.T) {
	t.Parallel()

	orgID := xdb.NewID(31)
	root := testutils.NewTestCA(t, "Revoking Root", nil)
	l1 := testutils.NewTestCA(t, "Revoking L1", root)
	// a CA of the same name with another key
	namesake := testutils.NewTestCA(t, "Revoking L1", root)
	revoked := testutils.NewTestCA(t, "Revoked Issuing", l1)
	good := testutils.NewTestCA(t, "Good Issuing", l1)
	foreign := testutils.NewTestCA(t, "Foreign Issuing", namesake)

	row := func(c *testutils.TestCA, label string) *model.SignedIssuer {
		return &model.SignedIssuer{
			ID:           xdb.NewID(7101),
			OrgID:        orgID,
			Label:        label,
			Status:       pb.IssuerStatus_Active,
			SerialNumber: c.Cert.SerialNumber.String(),
			Pem:          testutils.CertPEM(c.Cert),
		}
	}
	upstream := issuerRowOf(orgID, xdb.ID(0), l1, pb.IssuerStatus_External)
	now := time.Now().UTC().Truncate(time.Second)
	revokedAt := now.Add(-2 * time.Hour)
	entry := func(c *testutils.TestCA, reason int) x509.RevocationListEntry {
		return x509.RevocationListEntry{
			SerialNumber:   c.Cert.SerialNumber,
			RevocationTime: revokedAt,
			ReasonCode:     reason,
		}
	}
	crl := signCrl(t, l1, &x509.RevocationList{
		Number:     big.NewInt(5),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(1001), RevocationTime: revokedAt},
			entry(revoked, 1),
			entry(foreign, 4),
		},
	})
	revocations, err := ca.NewRevocations(upstream, crl)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		"1001",
		revoked.Cert.SerialNumber.String(),
		foreign.Cert.SerialNumber.String(),
	}, revocations.Serials())

	list, err := revocations.Issuers([]*model.SignedIssuer{
		row(good, "good"),
		// its certificate names the CA, which did not sign it
		row(foreign, "foreign"),
		row(revoked, "revoked"),
	})
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "revoked", list[0].Issuer.Label)
	assert.Equal(t, revokedAt, list[0].RevokedAt)
	assert.Equal(t, pb.ReasonCode_KeyCompromise, list[0].Reason)

	// a row that does not parse is an error, and hides no other
	broken := row(revoked, "broken")
	broken.Pem = "not a certificate"
	list, err = revocations.Issuers([]*model.SignedIssuer{broken, row(revoked, "revoked")})
	assert.ErrorContains(t, err, "invalid certificate of issuer 7101")
	require.Len(t, list, 1)
	assert.Equal(t, "revoked", list[0].Issuer.Label)

	// the error names each of them
	second := row(revoked, "second")
	second.ID = xdb.NewID(7102)
	second.Pem = "not a certificate"
	list, err = revocations.Issuers([]*model.SignedIssuer{broken, second})
	assert.Empty(t, list)
	assert.ErrorContains(t, err, "invalid certificate of issuer 7101")
	assert.ErrorContains(t, err, "invalid certificate of issuer 7102")

	upstream.Pem = "not a certificate"
	_, err = ca.NewRevocations(upstream, crl)
	assert.ErrorContains(t, err, "invalid certificate of issuer 7001")
}

// crlRowOf returns the row of a CRL with the number that the CA signed,
// which lists the certificates
func crlRowOf(t *testing.T, c *testutils.TestCA, number int64, nextUpdate time.Time, revoked ...*testutils.TestCA) *model.Crl {
	t.Helper()
	template := &x509.RevocationList{
		Number:     big.NewInt(number),
		ThisUpdate: nextUpdate.Add(-48 * time.Hour),
		NextUpdate: nextUpdate,
	}
	for _, r := range revoked {
		template.RevokedCertificateEntries = append(template.RevokedCertificateEntries, x509.RevocationListEntry{
			SerialNumber:   r.Cert.SerialNumber,
			RevocationTime: nextUpdate.Add(-50 * time.Hour),
			ReasonCode:     int(pb.ReasonCode_KeyCompromise),
		})
	}
	return &model.Crl{
		Ikid:       issuerRowOf(xdb.NewID(1), xdb.ID(0), c, pb.IssuerStatus_External).Skid,
		CrlNumber:  number,
		NextUpdate: xdb.UTC(nextUpdate),
		Pem:        crlPEM(signCrl(t, c, template).Raw),
	}
}

func TestFindChainRevocation(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	root := testutils.NewTestCA(t, "Chain Root", nil)
	l1 := testutils.NewTestCA(t, "Chain L1", root)
	issuing := testutils.NewTestCA(t, "Chain Issuing", l1)
	other := testutils.NewTestCA(t, "Chain Other", l1)
	stranger := testutils.NewTestCA(t, "Chain Stranger", nil)
	row := issuerRowOf(xdb.NewID(31), xdb.ID(0), issuing, pb.IssuerStatus_Active)
	next := time.Now().UTC().Truncate(time.Second).Add(24 * time.Hour)
	past := next.AddDate(0, 0, -30)

	// a list of a stranger under the key identifier of the CA
	forged := crlRowOf(t, stranger, 3, next, issuing)
	forged.Ikid = crlRowOf(t, l1, 1, next).Ikid
	garbled := crlRowOf(t, l1, 4, next)
	garbled.Pem = "not a CRL"
	truncated := crlRowOf(t, l1, 4, next)
	truncated.Pem = crlPEM([]byte("not a CRL"))

	tcases := []struct {
		name string
		crls []*model.Crl
		exp  *ca.ChainRevocation
		err  string
	}{
		{name: "no CRL"},
		{
			name: "not listed",
			crls: []*model.Crl{crlRowOf(t, l1, 1, next, other), crlRowOf(t, root, 1, next)},
		},
		{
			name: "the issuer",
			crls: []*model.Crl{crlRowOf(t, l1, 7, next, other, issuing), crlRowOf(t, root, 1, next)},
			exp: &ca.ChainRevocation{
				Subject:   issuing.Cert.Subject.String(),
				IsIssuer:  true,
				Issuer:    l1.Cert.Subject.String(),
				CrlNumber: 7,
				RevokedAt: next.Add(-50 * time.Hour),
				Reason:    pb.ReasonCode_KeyCompromise,
			},
		},
		{
			name: "a CA above it",
			crls: []*model.Crl{crlRowOf(t, l1, 7, next), crlRowOf(t, root, 9, next, l1)},
			exp: &ca.ChainRevocation{
				Subject:   l1.Cert.Subject.String(),
				Issuer:    root.Cert.Subject.String(),
				CrlNumber: 9,
				RevokedAt: next.Add(-50 * time.Hour),
				Reason:    pb.ReasonCode_KeyCompromise,
			},
		},
		{
			name: "past its next update",
			crls: []*model.Crl{crlRowOf(t, l1, 2, past, issuing)},
			exp: &ca.ChainRevocation{
				Subject:   issuing.Cert.Subject.String(),
				IsIssuer:  true,
				Issuer:    l1.Cert.Subject.String(),
				CrlNumber: 2,
				RevokedAt: past.Add(-50 * time.Hour),
				Reason:    pb.ReasonCode_KeyCompromise,
			},
		},
		{
			name: "not signed by the CA",
			crls: []*model.Crl{forged},
		},
		{
			name: "not a PEM block",
			crls: []*model.Crl{garbled},
			err:  "invalid CRL 4 of " + garbled.Ikid + ": not a PEM \"X509 CRL\" block",
		},
		{
			name: "does not parse",
			crls: []*model.Crl{truncated},
			err:  "invalid CRL 4 of " + garbled.Ikid + ": ",
		},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			db := newFakeDb()
			for _, crl := range tc.crls {
				db.crls[crl.Ikid] = crl
			}
			got, err := ca.FindChainRevocation(ctx, db, row)
			if tc.err != "" {
				assert.ErrorContains(t, err, tc.err)
				assert.Nil(t, got)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.exp, got)
		})
	}

	// a CA changed its key: the certificate of the new key has the name of
	// the CA as its issuer and is signed by the old key, which is the root.
	// The chain does not end there, and the old key can revoke the new one
	oldKey := testutils.NewTestCA(t, "Rollover CA", nil)
	newKey := testutils.NewTestCA(t, "Rollover CA", oldKey)
	require.Equal(t, newKey.Cert.RawIssuer, newKey.Cert.RawSubject)
	under := issuerRowOf(xdb.NewID(31), xdb.ID(0), testutils.NewTestCA(t, "Under Rollover", newKey), pb.IssuerStatus_Active)
	rollover := newFakeDb()
	revokedKey := crlRowOf(t, oldKey, 2, next, newKey)
	rollover.crls[revokedKey.Ikid] = revokedKey
	found, err := ca.FindChainRevocation(ctx, rollover, under)
	require.NoError(t, err)
	require.NotNil(t, found)
	assert.False(t, found.IsIssuer)
	assert.EqualValues(t, 2, found.CrlNumber)

	// the deployment serves a CRL of the same key under another name, about
	// other certificates: the serial number says nothing about the issuer
	renamed := *l1
	renamedCert := *l1.Cert
	renamedCert.RawSubject = stranger.Cert.RawSubject
	renamed.Cert = &renamedCert
	named := newFakeDb()
	sameKey := crlRowOf(t, &renamed, 2, next, issuing)
	require.Equal(t, crlRowOf(t, l1, 1, next).Ikid, sameKey.Ikid)
	named.crls[sameKey.Ikid] = sameKey
	found, err = ca.FindChainRevocation(ctx, named, row)
	require.NoError(t, err)
	assert.Nil(t, found)

	// a root has no CA above it: nothing is read
	db := newFakeDb()
	got, err := ca.FindChainRevocation(ctx, db, issuerRowOf(xdb.NewID(31), xdb.ID(0), root, pb.IssuerStatus_Active))
	require.NoError(t, err)
	assert.Nil(t, got)
	assert.Zero(t, db.Calls("GetCrls"))

	db.Err = errors.New("db down")
	_, err = ca.FindChainRevocation(ctx, db, row)
	assert.EqualError(t, err, "unable to read current CRLs: db down")
	broken := *row
	broken.Pem = "not a certificate"
	_, err = ca.FindChainRevocation(ctx, db, &broken)
	assert.ErrorContains(t, err, "invalid issuer certificate")
}

// TestRevocationReporter_ReportAll covers the stored CRLs of the upstream
// CAs: each issuer they revoke is reported to its org once for a CRL, and
// again when its report failed
func TestRevocationReporter_ReportAll(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	const source = "reporter-test"
	root := testutils.NewTestCA(t, "Report Root", nil)
	l1 := testutils.NewTestCA(t, "Report L1", root)
	silent := testutils.NewTestCA(t, "Report Silent", root)
	revoked := testutils.NewTestCA(t, "Report Revoked", l1)
	archived := testutils.NewTestCA(t, "Report Archived", l1)
	good := testutils.NewTestCA(t, "Report Good", l1)
	next := time.Now().UTC().Truncate(time.Second).Add(24 * time.Hour)

	db := newFakeDb()
	add := func(org uint64, label string, c *testutils.TestCA, status pb.IssuerStatus_Enum, crlNumber int64) *model.Issuer {
		m := issuerRowOf(xdb.NewID(org), xdb.ID(0), c, status)
		m.ID = db.id()
		m.Label = label
		m.CrlNumber = crlNumber
		db.issuers[m.ID.UInt64()] = m
		return m
	}
	store := db.storeCrl
	// two orgs are under the CA; one has another CA without a CRL
	for _, org := range []uint64{1, 2} {
		add(org, "upstream-l1", l1, pb.IssuerStatus_External, 5)
	}
	add(1, "upstream-silent", silent, pb.IssuerStatus_External, 0)
	target := add(2, "revoked", revoked, pb.IssuerStatus_Active, 0)
	add(2, "archived", archived, pb.IssuerStatus_Archived, 0)
	add(1, "good", good, pb.IssuerStatus_Active, 0)
	store(crlRowOf(t, l1, 5, next, revoked, archived))

	reporter := ca.NewRevocationReporter(db, source)
	res, err := reporter.ReportAll(ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.ReportResult{Reported: 1}, res)
	require.Len(t, db.events, 1)
	evt := db.events[0]
	assert.Equal(t, pb.EventType_CertificateRevoked, evt.Type)
	assert.Equal(t, source, evt.Source.String())
	assert.Equal(t, target.OrgID.UInt64(), evt.OrgID.UInt64())
	assert.Empty(t, evt.Email.String(), "no actor")
	assert.Equal(t, `issuer "revoked" is still Active, and CRL 5 of "`+l1.Cert.Subject.String()+
		`" revokes its certificate since `+next.Add(-50*time.Hour).Format(time.RFC3339)+`: KeyCompromise`, evt.Description.String())
	assert.Equal(t, 1, db.Calls("ListSignedIssuers"), "one CRL for the two orgs")

	// the next run has nothing to say, and reads no CRL and no issuer, until
	// a newer CRL lists the issuer
	db.ResetCalls()
	res, err = reporter.ReportAll(ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.ReportResult{}, res)
	assert.Equal(t, 1, db.Calls("ListUnreportedCrls"))
	assert.Zero(t, db.Calls("GetCrl"))
	assert.Zero(t, db.Calls("ListSignedIssuers"))
	store(crlRowOf(t, l1, 6, next, revoked))
	res, err = reporter.ReportAll(ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.ReportResult{Reported: 1}, res)
	assert.Len(t, db.events, 2)

	// the root revokes the CA: one of the two orgs is not told, and is by
	// the next run, which does not repeat the other one
	for _, org := range []uint64{1, 2} {
		add(org, "upstream-root", root, pb.IssuerStatus_External, 1)
	}
	store(crlRowOf(t, root, 1, next, l1))
	db.eventErrOrg = 1
	res, err = reporter.ReportAll(ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.ReportResult{Reported: 1, Failed: 1}, res)
	db.eventErrOrg = 0
	res, err = reporter.ReportAll(ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.ReportResult{Reported: 1}, res)
	require.Len(t, db.events, 4)
	assert.EqualValues(t, 2, db.events[2].OrgID.UInt64())
	assert.EqualValues(t, 1, db.events[3].OrgID.UInt64())

	// a CRL that does not parse stops no other
	broken := crlRowOf(t, root, 2, next)
	broken.Pem = "not a CRL"
	store(broken)
	store(crlRowOf(t, l1, 7, next, revoked))
	res, err = reporter.ReportAll(ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.ReportResult{Reported: 1, Failed: 1}, res)

	// a CRL without entries is done as well
	store(crlRowOf(t, root, 3, next))
	res, err = reporter.ReportAll(ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.ReportResult{}, res)

	// a failure of the DB: the CRL stays to be reported
	db.ErrOn = "ListUnreportedCrls"
	_, err = reporter.ReportAll(ctx)
	assert.EqualError(t, err, "unable to list the CRLs to report: ListUnreportedCrls failed")
	store(crlRowOf(t, l1, 8, next, revoked))
	for _, method := range []string{"GetCrl", "GetIssuerBySKID", "ListSignedIssuers", "ReportRevokedIssuer"} {
		db.ErrOn = method
		res, err = reporter.ReportAll(ctx)
		require.NoError(t, err, "logged and counted")
		assert.Equal(t, &ca.ReportResult{Failed: 1}, res, method)
	}
	db.ErrOn = "SetCrlReported"
	res, err = reporter.ReportAll(ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.ReportResult{Reported: 1, Failed: 1}, res)
	db.ErrOn = ""
	res, err = reporter.ReportAll(ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.ReportResult{}, res, "read again, and not reported twice")

	// an upstream CA that is gone since the list has nothing to report
	store(crlRowOf(t, testutils.NewTestCA(t, "Report Gone", nil), 1, next))
	res, err = reporter.ReportAll(ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.ReportResult{}, res)
}

// TestRevocationReporter_Report_Superseded covers a report that a newer CRL
// overtakes: the older CRL tells nobody, and does not end the report of the
// newer one
func TestRevocationReporter_Report_Superseded(t *testing.T) {
	t.Parallel()

	ctx := context.Background()
	root := testutils.NewTestCA(t, "Superseded Root", nil)
	held := testutils.NewTestCA(t, "Superseded Held", root)
	next := time.Now().UTC().Add(24 * time.Hour)
	db := newFakeDb()
	upstream := issuerRowOf(xdb.NewID(1), xdb.ID(0), root, pb.IssuerStatus_External)
	upstream.ID = db.id()
	db.issuers[upstream.ID.UInt64()] = upstream
	issuer := issuerRowOf(xdb.NewID(2), xdb.ID(0), held, pb.IssuerStatus_Active)
	issuer.ID = db.id()
	db.issuers[issuer.ID.UInt64()] = issuer

	older := crlRowOf(t, root, 5, next, held)
	db.storeCrl(older)
	crl, err := ca.ParseCrl(older.Pem)
	require.NoError(t, err)
	db.storeCrl(crlRowOf(t, root, 6, next))

	reporter := ca.NewRevocationReporter(db, "test")
	assert.Equal(t, &ca.ReportResult{}, reporter.Report(ctx, upstream, older, crl))
	assert.Empty(t, db.events, "the hold is lifted")
	assert.Zero(t, db.reported[older.Ikid])
	res, err := reporter.ReportAll(ctx)
	require.NoError(t, err)
	assert.Equal(t, &ca.ReportResult{}, res)
	assert.EqualValues(t, 6, db.reported[older.Ikid])
}

// TestRevocationReporter_ReportAll_Stops covers the end of the context
// between two CRLs, and more CRLs than a page has that all fail: each is
// tried once in a run
func TestRevocationReporter_ReportAll_Stops(t *testing.T) {
	t.Parallel()

	const crls = 201
	db := newFakeDb()
	for i := range crls {
		ikid := fmt.Sprintf("%040d", i)
		db.storeCrl(&model.Crl{
			Ikid:      ikid,
			CrlNumber: 1,
			Pem:       "not a CRL",
		})
	}
	reporter := ca.NewRevocationReporter(db, "test")
	res, err := reporter.ReportAll(context.Background())
	require.NoError(t, err)
	assert.Equal(t, &ca.ReportResult{Failed: crls}, res)
	assert.Equal(t, 3, db.Calls("ListUnreportedCrls"))
	assert.Equal(t, crls, db.Calls("GetCrl"))

	db.ResetCalls()
	ctx, cancel := context.WithCancel(context.Background())
	stopping := &stoppingDb{fakeDb: db, stop: cancel}
	res, err = ca.NewRevocationReporter(stopping, "test").ReportAll(ctx)
	assert.ErrorIs(t, err, context.Canceled)
	assert.Equal(t, &ca.ReportResult{Failed: 1}, res)
	assert.Equal(t, 1, db.Calls("GetCrl"))
}

// stoppingDb ends the context of the run when the first CRL is read
type stoppingDb struct {
	*fakeDb
	stop func()
}

func (s *stoppingDb) GetCrl(ctx context.Context, ikid string) (*model.Crl, error) {
	s.stop()
	return s.fakeDb.GetCrl(ctx, ikid)
}

// TestRevocationReporter_Pages reports an upstream CA of more orgs than a
// page has, each once, and past the page of the upstream CAs
func TestRevocationReporter_Pages(t *testing.T) {
	t.Parallel()

	root := testutils.NewTestCA(t, "Report Pages Root", nil)
	l1 := testutils.NewTestCA(t, "Report Pages L1", root)
	const orgs = 201
	db := newFakeDb()
	for org := uint64(1); org <= orgs; org++ {
		m := issuerRowOf(xdb.NewID(org), xdb.ID(0), l1, pb.IssuerStatus_External)
		m.ID = db.id()
		db.issuers[m.ID.UInt64()] = m
	}
	// the row of the root is the first one, on the last page
	m := issuerRowOf(xdb.NewID(1), xdb.ID(0), root, pb.IssuerStatus_External)
	m.ID = xdb.NewID(1)
	m.CrlNumber = 1
	db.issuers[1] = m
	db.storeCrl(crlRowOf(t, root, 1, time.Now().Add(time.Hour), l1))

	res, err := ca.NewRevocationReporter(db, "test").ReportAll(context.Background())
	require.NoError(t, err)
	assert.Equal(t, &ca.ReportResult{Reported: orgs}, res)
	told := map[uint64]int{}
	for _, evt := range db.events {
		told[evt.OrgID.UInt64()]++
	}
	assert.Len(t, told, orgs)
}
