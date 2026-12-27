package ca_test

import (
	"context"
	"crypto/x509"
	"encoding/pem"
	"fmt"
	"math/big"
	"strconv"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"golang.org/x/crypto/ocsp"
)

// parseCRL parses the PEM of a stored CRL and verifies its signature
// against the issuer row
func parseCRL(t *testing.T, crl *model.Crl, issuer *model.Issuer) *x509.RevocationList {
	t.Helper()
	block, _ := pem.Decode([]byte(crl.Pem))
	require.NotNil(t, block)
	assert.Equal(t, ca.CrlPEMType, block.Type)
	list, err := x509.ParseRevocationList(block.Bytes)
	require.NoError(t, err)
	cert, err := certutil.ParseFromPEM([]byte(issuer.Pem))
	require.NoError(t, err)
	require.NoError(t, list.CheckSignatureFrom(cert))
	assert.Equal(t, cert.SubjectKeyId, list.AuthorityKeyId)
	return list
}

// serials returns the serial numbers of the CRL entries with their reasons
func serials(list *x509.RevocationList) map[string]int {
	res := map[string]int{}
	for _, e := range list.RevokedCertificateEntries {
		res[e.SerialNumber.String()] = e.ReasonCode
	}
	return res
}

func TestCrlDue(t *testing.T) {
	t.Parallel()
	now := time.Now()
	renewal := 12 * time.Hour
	crl := func(nextUpdate time.Time) *model.Crl {
		return &model.Crl{NextUpdate: xdb.UTC(nextUpdate)}
	}
	assert.True(t, ca.CrlDue(nil, renewal, now), "no CRL")
	assert.True(t, ca.CrlDue(crl(now.Add(-time.Hour)), renewal, now), "expired")
	assert.True(t, ca.CrlDue(crl(now.Add(renewal)), renewal, now), "at the renewal boundary")
	assert.True(t, ca.CrlDue(crl(now.Add(renewal-time.Minute)), renewal, now), "within the renewal period")
	assert.False(t, ca.CrlDue(crl(now.Add(renewal+time.Minute)), renewal, now), "not yet")
	assert.False(t, ca.CrlDue(crl(now.Add(time.Minute)), 0, now), "no renewal period: due at the next update")
}

func TestCrlPublisher_PublishCrl(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	org := xdb.NewID(1)
	h := f.org(org)
	pub := ca.NewCrlPublisher(f.db, f.registry)
	issuer := h.issuer
	start := time.Now().Truncate(time.Second)

	// the first CRL of an issuer: number 1, no entries, the default
	// validity of the issuer settings
	crl, published, err := pub.PublishCrl(f.ctx, issuer, false)
	require.NoError(t, err)
	require.True(t, published)
	assert.EqualValues(t, 1, crl.CrlNumber)
	assert.Equal(t, issuer.Skid, crl.Ikid)
	assert.Equal(t, issuer.ID.UInt64(), crl.IssuerID.UInt64())
	assert.Equal(t, org.UInt64(), crl.OrgID.UInt64())
	assert.Equal(t, issuer.Subject, crl.Issuer)
	assert.False(t, crl.ThisUpdate.UTC().Before(start))
	assert.Equal(t, authority.DefaultCRLExpiry, crl.NextUpdate.UTC().Sub(crl.ThisUpdate.UTC()))
	list := parseCRL(t, crl, issuer)
	assert.Empty(t, list.RevokedCertificateEntries)
	assert.EqualValues(t, 1, list.Number.Int64())
	assert.Equal(t, crl.ThisUpdate.UTC(), list.ThisUpdate)
	assert.Equal(t, crl.NextUpdate.UTC(), list.NextUpdate)
	row, err := f.db.GetIssuer(f.ctx, issuer.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, 1, row.CrlNumber, "the issuer records the number")

	// not due: the current CRL is returned
	again, published, err := pub.PublishCrl(f.ctx, row, false)
	require.NoError(t, err)
	assert.False(t, published)
	assert.Equal(t, crl.ID.UInt64(), again.ID.UInt64())
	assert.EqualValues(t, 1, again.CrlNumber)

	// forced: the next number
	crl2, published, err := pub.PublishCrl(f.ctx, row, true)
	require.NoError(t, err)
	assert.True(t, published)
	assert.EqualValues(t, 2, crl2.CrlNumber)
	assert.Equal(t, crl.ID.UInt64(), crl2.ID.UInt64(), "the current CRL is replaced")
	assert.EqualValues(t, 2, parseCRL(t, crl2, issuer).Number.Int64())

	// due by the renewal period
	f.db.setCrlNextUpdate(issuer.Skid, time.Now().Add(authority.DefaultCRLRenewal-time.Minute))
	row, err = f.db.GetIssuer(f.ctx, issuer.ID.UInt64())
	require.NoError(t, err)
	crl3, published, err := pub.PublishCrl(f.ctx, row, false)
	require.NoError(t, err)
	assert.True(t, published)
	assert.EqualValues(t, 3, crl3.CrlNumber)

	// the entries: the revocations of the certificates that are still
	// valid, with their reasons, across pages; an expired one is left out
	now := time.Now()
	f.db.revoke(issuer, "1001", now.Add(time.Hour), now.Add(-time.Hour), pb.ReasonCode_KeyCompromise)
	f.db.revoke(issuer, "1002", now.Add(time.Hour), now.Add(-time.Minute), pb.ReasonCode_Unspecified)
	f.db.revoke(issuer, "1003", now.Add(-time.Minute), now.Add(-time.Hour), pb.ReasonCode_CessationOfOperation)
	f.db.revoke(h.root, "1004", now.Add(time.Hour), now.Add(-time.Hour), pb.ReasonCode_Superseded)
	for i := range 1100 {
		f.db.revoke(issuer, fmt.Sprintf("%d", 2000+i), now.Add(time.Hour), now.Add(-time.Hour), pb.ReasonCode_CertificateHold)
	}
	f.db.ResetCalls()
	row, err = f.db.GetIssuer(f.ctx, issuer.ID.UInt64())
	require.NoError(t, err)
	crl4, published, err := pub.PublishCrl(f.ctx, row, true)
	require.NoError(t, err)
	assert.True(t, published)
	assert.EqualValues(t, 4, crl4.CrlNumber)
	assert.Equal(t, 2, f.db.Calls("ListRevoked"), "two pages of entries")
	list = parseCRL(t, crl4, issuer)
	entries := serials(list)
	assert.Len(t, entries, 1102)
	assert.Equal(t, ocsp.KeyCompromise, entries["1001"])
	assert.Equal(t, ocsp.Unspecified, entries["1002"])
	assert.Equal(t, ocsp.CertificateHold, entries["2000"])
	assert.NotContains(t, entries, "1003", "expired")
	assert.NotContains(t, entries, "1004", "another issuer's")
	for _, e := range list.RevokedCertificateEntries {
		if e.SerialNumber.Cmp(big.NewInt(1001)) == 0 {
			assert.Equal(t, now.Add(-time.Hour).Truncate(time.Second).UTC(), e.RevocationTime)
		}
	}

	// the root's CRL carries the root's revocation only
	rootCrl, published, err := pub.PublishCrl(f.ctx, h.root, false)
	require.NoError(t, err)
	assert.True(t, published)
	assert.Equal(t, map[string]int{"1004": ocsp.Superseded}, serials(parseCRL(t, rootCrl, h.root)))

	// the validity is capped at the expiry of the issuer certificate
	f.profile(org, xdb.ID(0), &pb.CertProfile{
		Label:       "SHORT",
		IssuerLabel: rootLabel,
		Expiry:      "2h",
		Backdate:    "30m",
		Usages:      []string{"cert sign", "crl sign"},
		CAConstraint: &pb.CAConstraint{
			IsCA:       true,
			MaxPathLen: 0,
		},
	})
	soon := f.child(h.root, "SHORT", org, xdb.ID(0), "SOON", pb.AuthorityType_Issuing, &pb.IssuerConfig{
		CrlExpiry: "720h",
	})
	soonCrl, published, err := pub.PublishCrl(f.ctx, soon, false)
	require.NoError(t, err)
	assert.True(t, published)
	soonCert, err := certutil.ParseFromPEM([]byte(soon.Pem))
	require.NoError(t, err)
	assert.Equal(t, soonCert.NotAfter.UTC(), soonCrl.NextUpdate.UTC())
}

func TestCrlPublisher_PublishCrl_Stale(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	org := xdb.NewID(1)
	h := f.org(org)
	pub := ca.NewCrlPublisher(f.db, f.registry)

	// another publisher stores number 1 first: the CRL is signed again
	// with number 2 when forced
	f.db.Stale = 1
	crl, published, err := pub.PublishCrl(f.ctx, h.issuer, true)
	require.NoError(t, err)
	assert.True(t, published)
	assert.EqualValues(t, 2, crl.CrlNumber)
	assert.NotEqual(t, "other publisher", crl.Pem)
	row, err := f.db.GetIssuer(f.ctx, h.issuer.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, 2, row.CrlNumber)

	// the other publisher's CRL is fresh: not forced, it is kept
	f.db.Stale = 1
	f.db.setCrlNextUpdate(h.issuer.Skid, time.Now().Add(time.Minute))
	crl, published, err = pub.PublishCrl(f.ctx, row, false)
	require.NoError(t, err)
	assert.False(t, published)
	assert.EqualValues(t, 3, crl.CrlNumber)
	assert.Equal(t, "other publisher", crl.Pem)

	// a number that is stale again after the retry is an error
	f.db.Stale = 2
	_, _, err = pub.PublishCrl(f.ctx, row, true)
	assert.ErrorContains(t, err, "crl number is not greater than the issuer's crl number")
	assert.ErrorContains(t, err, "unable to publish CRL of issuer")
	assert.Zero(t, f.db.Stale, "two attempts")
	row, err = f.db.GetIssuer(f.ctx, h.issuer.ID.UInt64())
	require.NoError(t, err)
	assert.EqualValues(t, 4, row.CrlNumber, "the numbers of the other publisher: 3 on the first attempt, 4 on the retry")

	// the row that is read again after the other publisher's CRL is the
	// one of an issuer that another instance destroyed, which is not
	// invalidated here: no CRL is signed again
	f.db.Stale = 1
	f.db.setIssuerStatus(h.issuer.ID, pb.IssuerStatus_Destroyed)
	_, _, err = pub.PublishCrl(f.ctx, row, true)
	assert.ErrorIs(t, err, ca.ErrIssuerNotActive)
	assert.Zero(t, f.db.Stale, "one attempt")
	current, err := f.db.GetCrl(f.ctx, h.issuer.Skid)
	require.NoError(t, err)
	assert.Equal(t, "other publisher", current.Pem)
}

// staleDb is a fake DB that runs then, once, after it refused a CRL because
// another publisher stored one of the issuer first: what another instance
// does before the publisher reads the issuer again
type staleDb struct {
	*fakeDb
	then func()
}

func (d *staleDb) PublishCrl(ctx context.Context, m *model.Crl) (*model.Crl, error) {
	res, err := d.fakeDb.PublishCrl(ctx, m)
	if errors.Is(err, db.ErrStaleCrlNumber) && d.then != nil {
		then := d.then
		d.then = nil
		then()
	}
	return res, err
}

// TestCrlPublisher_PublishCrl_StaleChanged covers the issuer that changed
// when the publisher reads its row again, after another publisher stored a
// CRL of the issuer first, by another instance, which invalidates nothing
// here: the CRL is signed with the next number by the issuer of the row that
// was read, with its settings, not by the one that was loaded before, and an
// issuer that was deleted is ErrIssuerNotFound, as it is when it was deleted
// before its CRL is stored.
func TestCrlPublisher_PublishCrl_StaleChanged(t *testing.T) {
	t.Parallel()
	const changedCrlExpiry = 36 * time.Hour
	// loaded returns a publisher whose registry has the issuer of the org in
	// memory, with the row that the publisher has, and the validity of the
	// CRL that it signs
	loaded := func(t *testing.T) (*fixture, *staleDb, *ca.CrlPublisher, *model.Issuer, time.Duration) {
		t.Helper()
		f := newFixture(t)
		h := f.org(xdb.NewID(1))
		stale := &staleDb{fakeDb: f.db}
		pub := ca.NewCrlPublisher(stale, f.registry)
		crl, published, err := pub.PublishCrl(f.ctx, h.issuer, true)
		require.NoError(t, err)
		require.True(t, published)
		row, err := f.db.GetIssuer(f.ctx, h.issuer.ID.UInt64())
		require.NoError(t, err)
		return f, stale, pub, row, crl.NextUpdate.UTC().Sub(crl.ThisUpdate.UTC())
	}

	t.Run("the settings", func(t *testing.T) {
		t.Parallel()
		f, stale, pub, row, expiry := loaded(t)
		require.NotEqual(t, changedCrlExpiry, expiry)
		f.db.Stale = 1
		stale.then = func() {
			cfg, err := row.GetConfig()
			require.NoError(t, err)
			cfg.CrlExpiry = changedCrlExpiry.String()
			f.changedElsewhere(row, cfg)
		}
		f.db.ResetCalls()
		crl, published, err := pub.PublishCrl(f.ctx, row, true)
		require.NoError(t, err)
		assert.True(t, published)
		assert.EqualValues(t, row.CrlNumber+2, crl.CrlNumber, "the number after the one of the other publisher")
		assert.Equal(t, changedCrlExpiry, crl.NextUpdate.UTC().Sub(crl.ThisUpdate.UTC()), "signed by the issuer of the row that was read again")
		assert.Equal(t, 1, f.db.Calls(readGetIssuer), "one read of the row")
		issuer, err := f.registry.Issuer(f.ctx, row)
		require.NoError(t, err)
		assert.Equal(t, changedCrlExpiry, issuer.CrlExpiry(), "which is the one in memory now")
	})

	t.Run("the renewal period", func(t *testing.T) {
		t.Parallel()
		f, stale, pub, row, expiry := loaded(t)
		// the CRL is due, and the one of the other publisher is not, by
		// the renewal period that the publisher has; by the one of the row
		// that is read again it is due as well
		f.db.setCrlNextUpdate(row.Skid, time.Now())
		f.db.Stale = 1
		stale.then = func() {
			cfg, err := row.GetConfig()
			require.NoError(t, err)
			cfg.CrlRenewal = (2 * expiry).String()
			f.changedElsewhere(row, cfg)
		}
		crl, published, err := pub.PublishCrl(f.ctx, row, false)
		require.NoError(t, err)
		assert.True(t, published, "the settings of the row that was read again say when a CRL is due")
		assert.EqualValues(t, row.CrlNumber+2, crl.CrlNumber)
		assert.NotEqual(t, "other publisher", crl.Pem)
	})

	t.Run("destroyed, and not forced", func(t *testing.T) {
		t.Parallel()
		f, stale, pub, row, _ := loaded(t)
		// the CRL is due, and the one of the other publisher is not: the
		// issuer that publishes no CRL any more is refused all the same
		f.db.setCrlNextUpdate(row.Skid, time.Now())
		f.db.Stale = 1
		stale.then = func() {
			f.db.setIssuerStatus(row.ID, pb.IssuerStatus_Destroyed)
		}
		_, _, err := pub.PublishCrl(f.ctx, row, false)
		assert.ErrorIs(t, err, ca.ErrIssuerNotActive)
		assert.Zero(t, f.db.Stale, "one attempt")
	})

	t.Run("deleted before the row is read again", func(t *testing.T) {
		t.Parallel()
		f, stale, pub, row, _ := loaded(t)
		f.db.Stale = 1
		stale.then = func() {
			f.db.deleteIssuer(row.ID)
		}
		_, _, err := pub.PublishCrl(f.ctx, row, true)
		assert.ErrorIs(t, err, ca.ErrIssuerNotFound)
		assert.Zero(t, f.db.Stale, "one attempt")
	})

	t.Run("deleted before the CRL is stored", func(t *testing.T) {
		t.Parallel()
		f, _, pub, row, _ := loaded(t)
		// the issuer is in memory, and the row of the caller is not older
		f.db.deleteIssuer(row.ID)
		f.db.ResetCalls()
		_, _, err := pub.PublishCrl(f.ctx, row, true)
		assert.ErrorIs(t, err, ca.ErrIssuerNotFound)
		assert.Zero(t, f.db.Calls(readGetIssuer), "memory served the issuer")
	})
}

// TestCrlPublisher_PublishCrl_StaleNotNeeded covers the order of a
// publication after another publisher stored a CRL of the issuer first: the
// publisher reads the row and the current CRL again, and resolves the signer
// only when a CRL is still to be signed. The issuer left memory meanwhile, by
// an invalidation, and cannot be built any more. A publication that is not
// forced returns the CRL of the other publisher, which is not due, and loads
// nothing: the build would fail a publication that has nothing to sign. A
// forced one signs, so it loads the signer, and fails on it.
func TestCrlPublisher_PublishCrl_StaleNotNeeded(t *testing.T) {
	t.Parallel()
	for _, force := range []bool{false, true} {
		t.Run("force "+strconv.FormatBool(force), func(t *testing.T) {
			t.Parallel()
			f := newHeldFixture(t)
			row := f.responder()
			id := idArg(row.ID.UInt64())
			stale := &staleDb{fakeDb: f.db}
			pub := ca.NewCrlPublisher(stale, f.registry)
			// the signer of the first attempt is in memory
			_, err := f.registry.Issuer(f.ctx, row)
			require.NoError(t, err)
			require.Equal(t, 1, f.builds())
			require.Equal(t, 1, f.held.count(readGetIssuer, id))

			f.db.Stale = 1
			stale.then = func() {
				f.deleteResponderProfile(t)
				f.registry.InvalidateIssuer(row)
			}
			f.db.ResetCalls()
			crl, published, err := pub.PublishCrl(f.ctx, row, force)
			assert.Zero(t, f.db.Stale, "the other publisher was first")
			assert.Equal(t, 2, f.held.count(readGetIssuer, id), "one read of the row")
			assert.Equal(t, 2, f.db.Calls(readGetCrl), "the current CRL, before the publication and after the CRL of the other publisher")
			assert.Zero(t, f.registry.Len())
			if force {
				require.ErrorContains(t, err, "is not found", "the signer of the row that was read is not built")
				assert.Equal(t, 2, f.builds(), "it is loaded once")
				return
			}
			require.NoError(t, err, "the CRL of the other publisher is the one: nothing is signed")
			assert.False(t, published)
			assert.Equal(t, "other publisher", crl.Pem)
			assert.Equal(t, 1, f.builds(), "no signer is loaded")
		})
	}
}

// TestCrlPublisher_PublishCrl_StaleBesideInvalidation covers a change of the
// issuer that is stored and invalidated while the publisher reads its row
// again, after another publisher stored a CRL first: the generation of that
// read was taken before it, so the signer that is built from the row is the
// one of a publication that ran beside the change, and is not kept. The
// lookups that follow find the row of the change.
func TestCrlPublisher_PublishCrl_StaleBesideInvalidation(t *testing.T) {
	t.Parallel()
	f := newHeldFixture(t)
	row := f.responder()
	stale := &staleDb{fakeDb: f.db}
	pub := ca.NewCrlPublisher(stale, f.registry)
	// the signer of the first attempt is in memory
	_, err := f.registry.Issuer(f.ctx, row)
	require.NoError(t, err)

	f.db.Stale = 1
	stale.then = func() {
		// the issuer leaves memory: the retry builds its signer
		f.registry.InvalidateIssuer(row)
	}
	var published bool
	var changed *model.Issuer
	f.held.during(t, readGetIssuer, idArg(row.ID.UInt64()), func() {
		_, published, err = pub.PublishCrl(f.ctx, row, true)
	}, func() {
		changed = f.changeSettings(row)
	})
	require.NoError(t, err)
	assert.True(t, published, "the publication ran beside the change")
	assert.Equal(t, 2, f.builds(), "the signer of the row that was read")
	assert.Zero(t, f.registry.Len(), "it is not kept")

	issuer, found, err := f.registry.IssuerBySKID(f.ctx, row.Skid)
	require.NoError(t, err)
	assert.Equal(t, changed.UpdatedAt.UnixMilli(), found.UpdatedAt.UnixMilli(), "the row of the change")
	assert.Equal(t, changedOcspExpiry, issuer.OcspExpiry())
}

func TestCrlPublisher_PublishCrl_Errors(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	org := xdb.NewID(1)
	h := f.org(org)
	pub := ca.NewCrlPublisher(f.db, f.registry)

	pending, err := f.keys.NewPendingIssuer(f.ctx, &ca.IssuerRequest{
		OrgID:    org,
		Label:    "PENDING",
		Type:     pb.AuthorityType_Issuing,
		Subject:  &csr.X509Subject{CommonName: "Pending CA"},
		Provider: f.kp,
	})
	require.NoError(t, err)
	pending, err = f.db.RegisterIssuer(f.ctx, pending, nil)
	require.NoError(t, err)
	_, _, err = pub.PublishCrl(f.ctx, pending, true)
	assert.ErrorIs(t, err, ca.ErrIssuerNotActive)
	destroyed := *h.issuer
	destroyed.Status = pb.IssuerStatus_Destroyed
	_, _, err = pub.PublishCrl(f.ctx, &destroyed, true)
	assert.ErrorIs(t, err, ca.ErrIssuerNotActive)

	expired := *h.issuer
	expired.NotAfter = xdb.UTC(time.Now().Add(-time.Minute))
	_, _, err = pub.PublishCrl(f.ctx, &expired, true)
	assert.ErrorIs(t, err, ca.ErrIssuerExpired)

	// a CA whose certificate has no cRLSign key usage publishes no CRL:
	// another party does, as for a STIR/SHAKEN authority
	f.profile(org, xdb.ID(0), &pb.CertProfile{
		Label:       "NOCRL",
		IssuerLabel: rootLabel,
		Expiry:      "8760h",
		Backdate:    "30m",
		Usages:      []string{"cert sign"},
		CAConstraint: &pb.CAConstraint{
			IsCA:       true,
			MaxPathLen: 0,
		},
	})
	noCrl := f.child(h.root, "NOCRL", org, xdb.ID(0), "NOCRL", pb.AuthorityType_Issuing, nil)
	assert.False(t, noCrl.CrlSign)
	assert.True(t, h.issuer.CrlSign)
	assert.True(t, h.root.CrlSign)
	f.db.ResetCalls()
	f.db.Err = errors.New("db down")
	_, _, err = pub.PublishCrl(f.ctx, noCrl, true)
	assert.ErrorIs(t, err, ca.ErrIssuerNoCRLSign)
	_, _, err = pub.PublishCrl(f.ctx, noCrl, false)
	assert.ErrorIs(t, err, ca.ErrIssuerNoCRLSign)
	assert.Zero(t, f.db.Calls("GetCrl"))
	f.db.Err = nil
	_, err = f.db.GetCrl(f.ctx, noCrl.Skid)
	assert.True(t, xdb.IsNotFoundError(err), "nothing is stored: %v", err)

	// DB failures
	f.db.Err = errors.New("db down")
	_, _, err = pub.PublishCrl(f.ctx, h.issuer, true)
	assert.ErrorContains(t, err, "db down")
	f.db.Err = nil
	f.registry.Purge()
	f.db.revoke(h.issuer, "bad", time.Now().Add(time.Hour), time.Now(), pb.ReasonCode_Unspecified)
	_, _, err = pub.PublishCrl(f.ctx, h.issuer, true)
	assert.ErrorContains(t, err, `invalid serial number "bad" of revoked certificate`)
}

func TestCrlPublisher_PublishCrls(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	org1 := xdb.NewID(1)
	org2 := xdb.NewID(2)
	h1 := f.org(org1)
	h2 := f.org(org2)
	pub := ca.NewCrlPublisher(f.db, f.registry)

	// the issuers of a project, and of every status
	project := xdb.NewID(201)
	projectIssuer := f.child(h1.root, caProfile, org1, project, "PRJ", pb.AuthorityType_Issuing, nil)
	archived := f.child(h1.root, caProfile, org1, xdb.ID(0), "ARCHIVED", pb.AuthorityType_Issuing, nil)
	f.db.setIssuerStatus(archived.ID, pb.IssuerStatus_Archived)
	destroyed := f.child(h1.root, caProfile, org1, xdb.ID(0), "DESTROYED", pb.AuthorityType_Issuing, nil)
	f.db.setIssuerStatus(destroyed.ID, pb.IssuerStatus_Destroyed)
	expired := f.child(h1.root, caProfile, org1, xdb.ID(0), "EXPIRED", pb.AuthorityType_Issuing, nil)
	f.db.setIssuerNotAfter(expired.ID, time.Now().Add(-time.Minute))
	pending, err := f.keys.NewPendingIssuer(f.ctx, &ca.IssuerRequest{
		OrgID:    org1,
		Label:    "PENDING",
		Type:     pb.AuthorityType_Issuing,
		Subject:  &csr.X509Subject{CommonName: "Pending CA"},
		Provider: f.kp,
	})
	require.NoError(t, err)
	_, err = f.db.RegisterIssuer(f.ctx, pending, nil)
	require.NoError(t, err)

	ikids := func(res *ca.PublishCrlsResult) []string {
		var ids []string
		for _, crl := range res.Crls {
			ids = append(ids, crl.Ikid)
		}
		return ids
	}

	// every org: the Active and Archived issuers whose certificate is
	// valid, Active first, newest first within a status; the current CRLs
	// are read once per page of issuers
	f.db.ResetCalls()
	res, err := pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{AllOrgs: true})
	require.NoError(t, err)
	assert.Equal(t, []string{projectIssuer.Skid, h2.issuer.Skid, h2.root.Skid, h1.issuer.Skid, h1.root.Skid, archived.Skid}, ikids(res))
	assert.Equal(t, 1, res.Skipped, "the expired issuer")
	assert.Zero(t, res.Failed)
	for _, crl := range res.Crls {
		assert.EqualValues(t, 1, crl.CrlNumber)
	}
	assert.Equal(t, 2, f.db.Calls("GetCrls"), "a page of Active and a page of Archived issuers")
	assert.Zero(t, f.db.Calls("GetCrl"), "no lookup per issuer")

	// nothing is due now: the issuers are not loaded
	f.registry.Purge()
	f.db.ResetCalls()
	res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{AllOrgs: true})
	require.NoError(t, err)
	assert.Empty(t, res.Crls)
	assert.Equal(t, 7, res.Skipped)
	assert.Zero(t, res.Failed)
	assert.Zero(t, f.registry.Len(), "no signer is loaded when nothing is due")
	assert.Equal(t, 2, f.db.Calls("GetCrls"))
	assert.Zero(t, f.db.Calls("GetCrl"))

	// the scope of a tenant request: the org, a project, the visible
	// projects
	res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: org2, Force: true})
	require.NoError(t, err)
	assert.Equal(t, []string{h2.issuer.Skid, h2.root.Skid}, ikids(res))
	res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: org1, ProjectID: project, Force: true})
	require.NoError(t, err)
	assert.Equal(t, []string{projectIssuer.Skid}, ikids(res))
	res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: org1, ProjectIDs: []uint64{}, Force: true})
	require.NoError(t, err)
	assert.Equal(t, []string{h1.issuer.Skid, h1.root.Skid, archived.Skid}, ikids(res), "the org-wide issuers only")
	assert.Equal(t, 1, res.Skipped)
	_, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{})
	assert.ErrorContains(t, err, "org scope is required")

	// an issuer without the CRL signing usage publishes no CRL and is
	// skipped, forced or not; a failure does not stop the run: the issuer
	// whose settings do not parse fails; the due CRL of the issuing CA is
	// taken by another publisher first, whose fresh CRL is kept
	f.profile(org1, xdb.ID(0), &pb.CertProfile{
		Label:       "NOCRL",
		IssuerLabel: rootLabel,
		Expiry:      "8760h",
		Backdate:    "30m",
		Usages:      []string{"cert sign"},
		CAConstraint: &pb.CAConstraint{
			IsCA:       true,
			MaxPathLen: 0,
		},
	})
	noCrl := f.child(h1.root, "NOCRL", org1, xdb.ID(0), "NOCRL", pb.AuthorityType_Issuing, nil)
	res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: org1, ProjectIDs: []uint64{}, Force: true})
	require.NoError(t, err)
	assert.Zero(t, res.Failed)
	assert.NotContains(t, ikids(res), noCrl.Skid)
	assert.Equal(t, 2, res.Skipped, "the expired issuer and the one that signs no CRL")
	_, err = f.db.GetCrl(f.ctx, noCrl.Skid)
	assert.True(t, xdb.IsNotFoundError(err), "nothing is stored: %v", err)

	broken := f.child(h1.root, caProfile, org1, xdb.ID(0), "BROKEN", pb.AuthorityType_Issuing, nil)
	_, err = f.db.UpdateIssuer(f.ctx, &query.UpdateIssuerRequest{
		ID:     broken.ID.UInt64(),
		OrgID:  org1.UInt64(),
		Config: []byte(`{"CrlRenewal":"soon"}`),
	})
	require.NoError(t, err)
	f.db.setCrlNextUpdate(h1.issuer.Skid, time.Now())
	f.db.Stale = 1
	res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: org1, ProjectIDs: []uint64{}})
	require.NoError(t, err)
	assert.Equal(t, 1, res.Failed)
	assert.Empty(t, ikids(res))
	assert.Equal(t, 5, res.Skipped, "the root, the archived and the expired issuers, the one that signs no CRL, and the one another publisher served")
	assert.Zero(t, f.db.Stale)
	other, err := f.db.GetCrl(f.ctx, h1.issuer.Skid)
	require.NoError(t, err)
	assert.Equal(t, "other publisher", other.Pem)
	assert.EqualValues(t, 4, other.CrlNumber)
	_, _, err = pub.PublishCrl(f.ctx, noCrl, true)
	assert.ErrorIs(t, err, ca.ErrIssuerNoCRLSign)

	f.db.Err = errors.New("db down")
	_, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{AllOrgs: true})
	assert.EqualError(t, err, "unable to list issuers: db down")
	f.db.Err = nil
	f.db.ErrOn = "GetCrls"
	_, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{AllOrgs: true})
	assert.EqualError(t, err, "unable to read current CRLs: GetCrls failed")
}

// TestCrlPublisher_NoRegistry covers a publisher that was given no registry:
// it loads no issuer, so a CRL that is due fails with an error, and the CRLs
// that are not due are skipped with nothing loaded
func TestCrlPublisher_NoRegistry(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	h := f.org(xdb.NewID(1))
	pub := ca.NewCrlPublisher(f.db, nil)

	_, _, err := pub.PublishCrl(f.ctx, h.issuer, false)
	assert.EqualError(t, err, "CRL publisher has no registry to load the issuer")
	res, err := pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{AllOrgs: true})
	require.NoError(t, err)
	assert.Empty(t, res.Crls)
	assert.Equal(t, 2, res.Failed, "the root and the issuer have no CRL yet")

	// nothing is due once the CRLs are published
	published, err := ca.NewCrlPublisher(f.db, f.registry).PublishCrls(f.ctx, &ca.PublishCrlsRequest{AllOrgs: true})
	require.NoError(t, err)
	require.Len(t, published.Crls, 2)
	crl, signed, err := pub.PublishCrl(f.ctx, h.issuer, false)
	require.NoError(t, err)
	assert.False(t, signed)
	assert.Equal(t, h.issuer.Skid, crl.Ikid)
	res, err = pub.PublishCrls(f.ctx, &ca.PublishCrlsRequest{AllOrgs: true})
	require.NoError(t, err)
	assert.Zero(t, res.Failed)
	assert.Equal(t, 2, res.Skipped)
}

// TestCountCrls covers the CRL counts of the tenant summary: the issuers
// that publish CRLs by the state of their current CRL at a time, from the
// projected states the DB lists
func TestCountCrls(t *testing.T) {
	t.Parallel()
	now := time.Now()
	valid := now.Add(365 * 24 * time.Hour)
	var nextID uint64
	state := func(label string, notAfter, nextUpdate time.Time, cfg *pb.IssuerConfig) *model.CrlState {
		nextID++
		m := &model.CrlState{
			ID:       xdb.NewID(nextID),
			Label:    label,
			Skid:     label,
			NotAfter: xdb.UTC(notAfter),
		}
		if !nextUpdate.IsZero() {
			m.NextUpdate = xdb.UTC(nextUpdate)
		}
		if cfg != nil {
			var err error
			m.Config, err = model.MarshalJSONValue(cfg)
			require.NoError(t, err)
		}
		return m
	}

	states := []*model.CrlState{
		state("missing", valid, time.Time{}, nil),
		state("current", valid, now.Add(48*time.Hour), nil),
		// the default renewal period is 12 hours; a custom one of a day
		state("due", valid, now.Add(time.Hour), nil),
		state("due-custom", valid, now.Add(20*time.Hour), &pb.IssuerConfig{CrlRenewal: "24h"}),
		state("overdue", valid, now.Add(-time.Minute), nil),
		// an expired issuer certificate publishes no CRL
		state("expired", now.Add(-time.Minute), now.Add(48*time.Hour), nil),
	}
	res, err := ca.CountCrls(states, now)
	require.NoError(t, err)
	assert.Equal(t, &ca.CrlCounts{Issuers: 5, Current: 1, Due: 2, Overdue: 1, Missing: 1}, res)

	res, err = ca.CountCrls(nil, now)
	require.NoError(t, err)
	assert.Equal(t, &ca.CrlCounts{}, res)

	// the settings are read for a CRL that is neither missing nor overdue
	bad := &pb.IssuerConfig{CrlRenewal: "x"}
	_, err = ca.CountCrls([]*model.CrlState{state("bad", valid, now.Add(48*time.Hour), bad)}, now)
	assert.ErrorContains(t, err, "invalid config of issuer")
	res, err = ca.CountCrls([]*model.CrlState{
		state("bad-missing", valid, time.Time{}, bad),
		state("bad-overdue", valid, now.Add(-time.Minute), bad),
	}, now)
	require.NoError(t, err)
	assert.Equal(t, &ca.CrlCounts{Issuers: 2, Overdue: 1, Missing: 1}, res)
}
