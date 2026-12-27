package backend

import (
	"context"
	"crypto"
	"io"
	"sync"
	"testing"
	"testing/synctest"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	core "github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// The signing issuer of the tests of the time of a signing, and its times,
// which are the ones of the clock of a synctest bubble
const (
	clockRoot = "CLOCK_ROOT"
	clockCA   = "clock-ca"
	// clockBackdate is the backdate of caProfileDef, and clockExpiry its
	// validity
	clockBackdate = 30 * time.Minute
	clockExpiry   = 8760 * time.Hour
	// beforeHalf is the time of a minute just before its half, where the
	// minute of a NotBefore that is not requested changes, and overHalf the
	// time that passes the half from there
	beforeHalf = 30*time.Second - time.Second/10
	overHalf   = time.Second / 5
	// partOfSecond is what a certificate does not keep of a time
	partOfSecond = time.Second / 2
	// lockWait is longer than the time the issuer lets pass between the
	// start of a validity it is given and its signature
	lockWait = 2 * time.Minute
)

// certificateTx is the transaction of a signing: it takes the certificate
// with its event and refuses what the DB refuses (validIssuance). A signing
// makes no other call.
type certificateTx struct {
	db.AuthorityTx
	stored issuedStore
}

// RegisterCertificate stores the certificate with its event
func (f *certificateTx) RegisterCertificate(ctx context.Context, m *model.Certificate, evt *model.Event) (*model.Certificate, error) {
	return f.stored.register(ctx, m, evt)
}

// timedSigner is the key of an issuer that keeps the time of its last
// signature
type timedSigner struct {
	crypto.Signer
	mu sync.Mutex
	at time.Time
}

// Sign signs with the key
func (s *timedSigner) Sign(rand io.Reader, digest []byte, opts crypto.SignerOpts) ([]byte, error) {
	s.mu.Lock()
	s.at = time.Now()
	s.mu.Unlock()
	return s.Signer.Sign(rand, digest, opts)
}

// signedAt returns the time of the last signature of the key
func (s *timedSigner) signedAt() time.Time {
	s.mu.Lock()
	defer s.mu.Unlock()
	return s.at
}

// passingCtx is the context of a request in which time passes once, when
// its first value is read: a signing reads the caller of its request for
// the event it checks, between the check and the signature
type passingCtx struct {
	context.Context
	once sync.Once
	wait time.Duration
}

// Value lets the time pass before the first value is read
func (c *passingCtx) Value(key any) any {
	c.once.Do(func() {
		// the clock of the bubble: no time is waited
		time.Sleep(c.wait)
	})
	return c.Context.Value(key)
}

// clockOp returns the checked request of the certificate of a subordinate
// CA, as prepareSignIssuerCertificate makes it, and the key of its signing
// issuer. The issuer is a root made at the time of the caller, without a
// registry, whose cache has a goroutine of its own, so a synctest bubble can
// make it.
func clockOp(t *testing.T, notAfter time.Time) (*signIssuerCertificateOp, *timedSigner) {
	t.Helper()
	root := testutils.NewTestCA(t, "Clock Root", nil)
	rootPEM, err := certutil.EncodeToPEMString(false, root.Cert)
	require.NoError(t, err)
	profile, err := pbconv.ProfileFromPb(caProfileDef(clockCA, clockRoot))
	require.NoError(t, err)
	key := &timedSigner{Signer: root.Key}
	issuer, err := authority.CreateIssuer(&authority.IssuerConfig{
		Label: clockRoot,
		AIA:   &authority.AIAConfig{},
		Profiles: map[string]*authority.CertProfile{
			clockCA: profile,
		},
	}, []byte(rootPEM), nil, nil, key)
	require.NoError(t, err)
	row := &model.Issuer{
		ID:     xdb.NewID(7000),
		OrgID:  testOrgID(),
		Label:  clockRoot,
		Pem:    rootPEM,
		Status: pb.IssuerStatus_Active,
	}
	return &signIssuerCertificateOp{
		row: row,
		res: &core.Resolution{
			Issuer:      issuer,
			Row:         row,
			Profile:     profile,
			ProfileName: clockCA,
		},
		profile:   clockCA,
		certLabel: "tier",
		sub: &core.SubordinateRequest{
			Request:  string(requestFor(t, named("Clock Sub CA"))),
			NotAfter: notAfter,
		},
	}, key
}

// TestService_SignIssuerCertificate_Clock runs the signing of the
// certificate of a subordinate CA when time passed since its request was
// checked: the transaction of the signature may wait for the lock of the
// org, and the minute may change between the check and the signature. The
// request is checked once more in the transaction, and the signing issuer
// signs the validity of that check: the row that is stored has the validity
// of the certificate that was checked, and no request is refused, or signed
// with an empty validity, for the time it waited. The clock is the one of a
// synctest bubble, so the times are exact.
func TestService_SignIssuerCertificate_Clock(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		// before is the time of the minute the request is checked at
		before time.Duration
		// wait is the time between the check of the request and its
		// transaction, and within the time between the check of the
		// transaction and the signature
		wait, within time.Duration
		// ends is the validity the request asks for, counted from the start
		// of the validity of the transaction; zero is the one of the profile
		ends time.Duration
	}{
		{
			name: "at once",
		},
		{
			// the issuer signs no validity that starts before the one it
			// allows now: the one of the first check is too old
			name: "the transaction waits for the lock of the org",
			wait: lockWait,
		},
		{
			// a signature that computed its own validity would start a
			// minute later
			name:   "the minute changes between the check and the signature",
			before: beforeHalf,
			within: overHalf,
		},
		{
			// and would end in the second it starts in: the row the DB
			// refuses
			name:   "the minute changes before a validity of a minute",
			before: beforeHalf,
			within: overHalf,
			ends:   time.Minute + partOfSecond,
		},
		{
			name:   "the transaction waits and the minute changes",
			before: beforeHalf,
			wait:   lockWait,
			within: overHalf,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			synctest.Test(t, func(t *testing.T) {
				minute := time.Now().Truncate(time.Minute)
				// the validity of the transaction, which starts wait later
				notBefore := minute.Add(tc.wait - clockBackdate)
				notAfter := notBefore.Add(clockExpiry)
				var asked time.Time
				if tc.ends > 0 {
					asked = notBefore.Add(tc.ends)
					notAfter = asked.Truncate(time.Second)
				}
				op, key := clockOp(t, asked)
				ctx := testCtx(orgAdminUser, "1")
				// the clock of the bubble: no time is waited
				time.Sleep(tc.before)
				require.NoError(t, op.checkRequest(ctx), "the check of the request, before its transaction")
				first := op.certificate
				time.Sleep(tc.wait)

				tx := &certificateTx{
					stored: issuedStore{nextID: 8000},
				}
				passing := &passingCtx{
					Context: ctx,
					wait:    tc.within,
				}
				res, err := op.run(passing, tx)
				require.NoError(t, err)
				require.Equal(t, 1, tx.stored.count())
				row, evt := tx.stored.last()
				require.NotNil(t, evt)

				// the times of the calls: the check of the transaction, then
				// the time that passes, then the signature
				checked := op.certificate
				assert.True(t, checked.NotBefore.Equal(notBefore), "the check of the transaction: %s", checked.NotBefore)
				assert.Equal(t, tc.wait > 0, !first.NotBefore.Equal(checked.NotBefore), "the request is checked again")
				assert.WithinDuration(t, minute.Add(tc.before+tc.wait+tc.within), key.signedAt(), 0, "the signature comes after the time that passes")

				// the row has the validity of the certificate that was checked
				assert.WithinDuration(t, checked.NotBefore, row.NotBefore.UTC(), 0, "NotBefore")
				assert.WithinDuration(t, checked.NotAfter, row.NotAfter.UTC(), 0, "NotAfter")
				assert.WithinDuration(t, notAfter, row.NotAfter.UTC(), 0)
				require.NoError(t, row.Validate())
				crt, err := certutil.ParseFromPEM([]byte(row.Pem))
				require.NoError(t, err)
				assert.True(t, crt.NotBefore.Equal(checked.NotBefore))
				assert.True(t, crt.NotAfter.Equal(checked.NotAfter))
				assert.Equal(t, checked.RawSubject, crt.RawSubject)
				assert.Equal(t, row.Pb(), res.issuerCertificate.Certificate)
			})
		})
	}
}
