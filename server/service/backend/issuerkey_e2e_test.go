package backend_test

import (
	"context"
	"crypto"
	"crypto/rand"
	"crypto/sha256"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/pem"
	"math/big"
	"sync"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/server/service/backend"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// keyRegistered is the answer for a key that an issuer has
const keyRegistered = "issuer key is already registered"

// rootByKeyDigest returns a self-signed root of the key whose subject key
// identifier is the SHA-256 of the SubjectPublicKeyInfo, which is another
// method than the one of the roots of the tests
func rootByKeyDigest(t *testing.T, key crypto.Signer, cn string) *x509.Certificate {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(key.Public())
	require.NoError(t, err)
	skid := sha256.Sum256(spki)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	require.NoError(t, err)
	now := time.Now()
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               pkix.Name{CommonName: cn},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(24 * time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          skid[:],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, tmpl, key.Public(), key)
	require.NoError(t, err)
	crt, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return crt
}

// TestService_ImportIssuer_OneKey_EndToEnd imports, over the configured
// database, a key that an issuer has with a certificate that names it by
// another key identifier: it is refused as the key of an issuer, whichever
// org or label, and also after that issuer is archived, so that no issuer
// loses its key when another one is destroyed
func TestService_ImportIssuer_OneKey_EndToEnd(t *testing.T) {
	e := newOrgProvidersEnv(t)
	svc := e.instance(t, false)
	o := e.org(t, svc, "One Key")
	other := e.org(t, svc, "One Key Other")

	first := testutils.NewTestCA(t, "One Key Root", nil)
	der, err := x509.MarshalPKCS8PrivateKey(first.Key)
	require.NoError(t, err)
	keyPEM := string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
	held, err := svc.ImportIssuer(o.ctx, &privpb.ImportIssuerRequest{
		Label:       "ONE_KEY",
		Type:        pb.AuthorityType_Root,
		Certificate: testutils.CertPEM(first.Cert),
		KeyPem:      keyPEM,
	})
	require.NoError(t, err)

	again := rootByKeyDigest(t, first.Key, "One Key Root Again")
	require.NotEqual(t, first.Cert.SubjectKeyId, again.SubjectKeyId)
	refused := func(t *testing.T) {
		t.Helper()
		for _, org := range []*ownerOrg{o, other} {
			_, err := svc.ImportIssuer(org.ctx, &privpb.ImportIssuerRequest{
				Label:       "ONE_KEY_AGAIN",
				Type:        pb.AuthorityType_Root,
				Certificate: testutils.CertPEM(again),
				KeyPem:      keyPEM,
			})
			requireStatus(t, err, codes.AlreadyExists, keyRegistered)
		}
	}
	refused(t)

	archived, err := svc.UpdateIssuer(o.ctx, &privpb.UpdateIssuerRequest{ID: held.ID, Status: pb.IssuerStatus_Archived})
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Archived, archived.Status)
	refused(t)
}

// certByKeyDigest returns another certificate of a CA that its parent signed
// for the same key and subject, whose subject key identifier is the SHA-256
// of the SubjectPublicKeyInfo: the key of the CA under another identifier
func certByKeyDigest(t *testing.T, ca *testutils.TestCA) *x509.Certificate {
	t.Helper()
	spki, err := x509.MarshalPKIXPublicKey(ca.Key.Public())
	require.NoError(t, err)
	skid := sha256.Sum256(spki)
	serial, err := rand.Int(rand.Reader, new(big.Int).Lsh(big.NewInt(1), 120))
	require.NoError(t, err)
	tmpl := &x509.Certificate{
		SerialNumber:          serial,
		Subject:               ca.Cert.Subject,
		NotBefore:             ca.Cert.NotBefore,
		NotAfter:              ca.Cert.NotAfter,
		KeyUsage:              ca.Cert.KeyUsage,
		BasicConstraintsValid: true,
		IsCA:                  true,
		SubjectKeyId:          skid[:],
	}
	der, err := x509.CreateCertificate(rand.Reader, tmpl, ca.Parent.Cert, ca.Key.Public(), ca.Parent.Key)
	require.NoError(t, err)
	crt, err := x509.ParseCertificate(der)
	require.NoError(t, err)
	return crt
}

// pkcs8PEM returns the private key of a CA in PEM, as an import takes it
func pkcs8PEM(t *testing.T, ca *testutils.TestCA) string {
	t.Helper()
	der, err := x509.MarshalPKCS8PrivateKey(ca.Key)
	require.NoError(t, err)
	return string(pem.EncodeToMemory(&pem.Block{Type: "PRIVATE KEY", Bytes: der}))
}

// waitingForKey counts the locks of issuer keys that a backend waits for
const waitingForKey = `SELECT COUNT(*) FROM pg_locks WHERE pid = $1 AND locktype = 'advisory' AND NOT granted`

// stagedDb is the database of an instance whose operations tell the backend
// of their transaction, and stop once their issuer is registered, before the
// CAs above it are: there an operation that takes the locks of the two apart
// has the ones of its issuer and not yet the ones of the CAs above it
type stagedDb struct {
	db.Provider
	// begun is told the PostgreSQL backend of each transaction
	begun chan int
	// registered is told that the issuer of an operation is registered,
	// and proceed lets that operation go on; nil stops nothing
	registered chan struct{}
	proceed    chan struct{}
}

func (s *stagedDb) WithAuthorityTx(ctx context.Context, orgID uint64, exclusive bool, run func(db.AuthorityTx) error) error {
	return s.Provider.WithAuthorityTx(ctx, orgID, exclusive, func(tx db.AuthorityTx) error {
		var pid int
		err := tx.(db.Provider).QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid)
		if err != nil {
			return err
		}
		s.begun <- pid
		return run(&stagedTx{AuthorityTx: tx, db: s})
	})
}

// stagedTx is a transaction of stagedDb
type stagedTx struct {
	db.AuthorityTx
	db *stagedDb
}

func (tx *stagedTx) RegisterIssuer(ctx context.Context, m *model.Issuer, anchor *model.RootCertificate) (*model.Issuer, error) {
	res, err := tx.AuthorityTx.RegisterIssuer(ctx, m, anchor)
	if err == nil && tx.db.registered != nil {
		tx.db.registered <- struct{}{}
		<-tx.db.proceed
	}
	return res, err
}

// TestService_ImportIssuer_KeyLocks_EndToEnd imports, at the same time and
// over the configured database, a CA with its key and a CA below it whose
// chain names that key by another identifier, both under one root that the
// deployment has no key of. The two operations need the locks of the same
// keys: the key of the parent and the identifier of the root. The second
// one waits for the first, and both are imported: neither is ended by the
// database as one of two transactions that wait for each other
func TestService_ImportIssuer_KeyLocks_EndToEnd(t *testing.T) {
	e := newOrgProvidersEnv(t)
	a, b := e.org(t, e.instance(t, false), "Key Locks A"), e.org(t, e.instance(t, false), "Key Locks B")

	root := testutils.NewTestCA(t, "Key Locks Root", nil)
	parent := testutils.NewTestCA(t, "Key Locks Parent", root)
	// what the tier of the child has of its parent: the same key, named by
	// another identifier
	named := &testutils.TestCA{
		Key:    parent.Key,
		Cert:   certByKeyDigest(t, parent),
		Parent: root,
	}
	require.NotEqual(t, parent.Cert.SubjectKeyId, named.Cert.SubjectKeyId)
	child := testutils.NewTestCA(t, "Key Locks Child", named)
	rootPEM := testutils.CertPEM(root.Cert)
	parentKey, childKey := pkcs8PEM(t, parent), pkcs8PEM(t, child)

	held := &stagedDb{
		Provider:   e.provider,
		begun:      make(chan int, 1),
		registered: make(chan struct{}),
		proceed:    make(chan struct{}),
	}
	waiting := &stagedDb{
		Provider: e.provider,
		begun:    make(chan int, 1),
	}
	over := func(s *stagedDb) *backend.Service {
		staged := *e
		staged.provider = s
		return staged.instance(t, false)
	}
	first, second := over(held), over(waiting)
	release := sync.OnceFunc(func() { close(held.proceed) })
	defer release()

	parentDone, childDone := make(chan error, 1), make(chan error, 1)
	go func() {
		_, err := first.ImportIssuer(a.ctx, &privpb.ImportIssuerRequest{
			Label:       "KEY_LOCKS_PARENT",
			Type:        pb.AuthorityType_Intermediate,
			Certificate: testutils.CertPEM(parent.Cert),
			Root:        rootPEM,
			KeyPem:      parentKey,
		})
		parentDone <- err
	}()
	// the parent is registered, and the root above it is not yet
	select {
	case <-held.registered:
	case err := <-parentDone:
		require.NoError(t, err)
		require.Fail(t, "the import of the parent did not stop")
	}

	go func() {
		_, err := second.ImportIssuer(b.ctx, &privpb.ImportIssuerRequest{
			Label:         "KEY_LOCKS_CHILD",
			Type:          pb.AuthorityType_Issuing,
			Certificate:   testutils.CertPEM(child.Cert),
			Intermediates: testutils.CertPEM(named.Cert),
			Root:          rootPEM,
			KeyPem:        childKey,
		})
		childDone <- err
	}()
	var pid int
	select {
	case pid = <-waiting.begun:
	case err := <-childDone:
		require.NoError(t, err)
		require.Fail(t, "the import of the child opened no transaction")
	}
	require.Eventually(t, func() bool {
		var locks int
		err := e.provider.QueryRowContext(context.Background(), waitingForKey, pid).Scan(&locks)
		return err == nil && locks > 0
	}, 10*time.Second, 5*time.Millisecond, "the import of the child waits for a key of the parent")

	release()
	require.NoError(t, <-parentDone, "the import of the parent")
	require.NoError(t, <-childDone, "the import of the child")
}
