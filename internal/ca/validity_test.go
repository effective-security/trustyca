package ca_test

import (
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"testing"
	"testing/synctest"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Times of the tests of the validity of a certificate, which run on the
// clock of a synctest bubble
const (
	// clockBackdate is the backdate of the profiles of the tests
	clockBackdate = 30 * time.Minute
	// clockCA is the CA profile of the root of the tests
	clockCA = "clock-ca"
	// beforeHalf is the time of a minute just before its half, where the
	// minute of a NotBefore that is not requested changes, and overHalf the
	// time that passes the half from there
	beforeHalf = 30*time.Second - time.Second/10
	overHalf   = time.Second / 5
	// partOfSecond is what a certificate does not keep of a time
	partOfSecond = time.Second / 2
)

// clockSigner returns a root made at the time of the caller that signs with
// the profile. It is built without a registry, whose cache has a goroutine
// of its own, so a synctest bubble can make it.
func clockSigner(t *testing.T, def *pb.CertProfile) *ca.Resolution {
	t.Helper()
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	require.NoError(t, err)
	rootPEM := newSelfSignedCA(t, key, "Clock Root")
	profile, err := pbconv.ProfileFromPb(def)
	require.NoError(t, err)
	issuer, err := authority.CreateIssuer(&authority.IssuerConfig{
		Label: def.IssuerLabel,
		AIA:   &authority.AIAConfig{},
		Profiles: map[string]*authority.CertProfile{
			def.Label: profile,
		},
	}, []byte(rootPEM), nil, nil, key)
	require.NoError(t, err)
	return &ca.Resolution{
		Issuer: issuer,
		Row: &model.Issuer{
			Label: def.IssuerLabel,
			Pem:   rootPEM,
		},
		Profile:     profile,
		ProfileName: def.Label,
	}
}

// assertValidity compares the validity of a row with the times
func assertValidity(t *testing.T, row *model.Certificate, notBefore, notAfter time.Time) {
	t.Helper()
	assert.WithinDuration(t, notBefore, row.NotBefore.UTC(), 0, "NotBefore")
	assert.WithinDuration(t, notAfter, row.NotAfter.UTC(), 0, "NotAfter")
}

// TestCheckedCertificate_Validity signs the validity that was checked. The
// issuer computes the validity of a certificate from the time of the call,
// and a NotBefore that is not requested from its minute: a check and a
// signature on two sides of the half of a minute do not compute the same
// one, and a NotAfter that is within a second of the later NotBefore gives a
// certificate with an empty validity, whose row is not stored. The clock is
// the one of a synctest bubble, so the time between the two calls is exact.
func TestCheckedCertificate_Validity(t *testing.T) {
	t.Parallel()
	rec := &ca.CertificateRecord{
		OrgID:   xdb.NewID(1),
		Profile: peerProfile,
	}

	t.Run("the minute changes between the check and the signature", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			res := clockSigner(t, peerProfileDef(peerProfile, issuerLabel, "168h"))
			minute := time.Now().Truncate(time.Minute)
			notBefore := minute.Add(-clockBackdate)
			// the clock of the bubble: no time is waited
			time.Sleep(beforeHalf)
			req := csr.SignRequest{
				Request: newCSR(t, "clock.example.com"),
				Profile: res.ProfileName,
				// a part of a second after the NotBefore of the next minute
				NotAfter: notBefore.Add(time.Minute + partOfSecond),
			}
			checked, err := ca.PreviewCertificate(res, rec, req)
			require.NoError(t, err)
			assertValidity(t, checked.Row, notBefore, notBefore.Add(time.Minute))
			time.Sleep(overHalf)

			// a signature of the same request computes another validity,
			// which is empty in the certificate: the row the DB refuses
			crt, crtPEM, err := res.Issuer.Sign(t.Context(), req)
			require.NoError(t, err)
			assert.Equal(t, crt.NotBefore, crt.NotAfter)
			row, err := rec.Row(res.Issuer, crt, string(crtPEM))
			require.NoError(t, err)
			assert.EqualError(t, row.Validate(), noValidityRow)

			// the signature of the check has the validity of the check
			signed, err := checked.Sign(t.Context())
			require.NoError(t, err)
			require.NoError(t, signed.Validate())
			assertValidity(t, signed, notBefore, notBefore.Add(time.Minute))
		})
	})

	t.Run("backdate with a part of a second", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			def := peerProfileDef(peerProfile, issuerLabel, "168h")
			def.Backdate = (clockBackdate + partOfSecond).String()
			res := clockSigner(t, def)
			// the NotBefore the issuer computes is not a whole second, and
			// the certificate keeps the second it is in
			notBefore := time.Now().Truncate(time.Minute).Add(-clockBackdate - time.Second)
			checked, err := ca.PreviewCertificate(res, rec, csr.SignRequest{
				Request: newCSR(t, "clock.example.com"),
				Profile: res.ProfileName,
			})
			require.NoError(t, err)
			signed, err := checked.Sign(t.Context())
			require.NoError(t, err)
			require.NoError(t, signed.Validate())
			assertValidity(t, checked.Row, notBefore, notBefore.Add(7*24*time.Hour))
			assertValidity(t, signed, notBefore, notBefore.Add(7*24*time.Hour))
		})
	})

	t.Run("signature long after the check", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			res := clockSigner(t, peerProfileDef(peerProfile, issuerLabel, "168h"))
			checked, err := ca.PreviewCertificate(res, rec, csr.SignRequest{
				Request: newCSR(t, "clock.example.com"),
				Profile: res.ProfileName,
			})
			require.NoError(t, err)
			// the validity is the one of the time of the check
			time.Sleep(authority.MaxPreparedAge + time.Nanosecond)
			signed, err := checked.Sign(t.Context())
			require.ErrorIs(t, err, authority.ErrPreparedExpired)
			assert.NotErrorIs(t, err, csr.ErrInvalidRequest, "the request is not what is wrong")
			assert.Nil(t, signed)
		})
	})

	t.Run("subordinate", func(t *testing.T) {
		t.Parallel()
		synctest.Test(t, func(t *testing.T) {
			parent := clockSigner(t, caProfileDef(clockCA, issuerLabel))
			caRec := &ca.CertificateRecord{
				OrgID:   xdb.NewID(1),
				Profile: clockCA,
			}
			minute := time.Now().Truncate(time.Minute)
			notBefore := minute.Add(-clockBackdate)
			time.Sleep(beforeHalf)
			req := &ca.SubordinateRequest{
				Request:  newCSR(t, "Clock Sub CA"),
				NotAfter: notBefore.Add(time.Minute + partOfSecond),
			}
			preview, _, err := ca.PreviewSubordinate(parent, req)
			require.NoError(t, err)
			checked, err := caRec.PreviewRow(parent.Issuer, preview)
			require.NoError(t, err)
			assertValidity(t, checked, notBefore, notBefore.Add(time.Minute))
			time.Sleep(overHalf)

			// the request as it is computes another validity
			sub, err := ca.SignSubordinate(t.Context(), parent, req)
			require.NoError(t, err)
			assert.Equal(t, sub.Certificate.NotBefore, sub.Certificate.NotAfter)
			row, err := caRec.Row(parent.Issuer, sub.Certificate, sub.Pem)
			require.NoError(t, err)
			assert.EqualError(t, row.Validate(), noValidityRow)

			// and the one of the preview when it is pinned to it
			sub, err = ca.SignSubordinate(t.Context(), parent, req.Pinned(preview))
			require.NoError(t, err)
			row, err = caRec.Row(parent.Issuer, sub.Certificate, sub.Pem)
			require.NoError(t, err)
			require.NoError(t, row.Validate())
			assertValidity(t, row, notBefore, notBefore.Add(time.Minute))
			assert.True(t, req.NotAfter.Equal(notBefore.Add(time.Minute+partOfSecond)), "the request is not changed")
		})
	})
}
