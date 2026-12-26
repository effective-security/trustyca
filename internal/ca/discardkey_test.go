package ca_test

import (
	"bytes"
	"context"
	"crypto"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// keepingProvider keeps its keys, as a KMS or an HSM does: it exports the URI
// of a key and never the key. It destroys nothing for a context that has
// ended.
type keepingProvider struct {
	*inmemcrypto.Provider
	// made counts the keys made, with those destroyed since
	made atomic.Int32
	// onExport runs when a key is exported, the last request to the provider
	// before the certificate is signed; its error is the one of the export
	onExport func() error
	// destroyErr fails the destruction of a key when set
	destroyErr error
}

func (p *keepingProvider) GenerateKey(ctx context.Context, req *cryptoprov.GenerateKeyRequest) (crypto.PrivateKey, error) {
	p.made.Add(1)
	return p.Provider.GenerateKey(ctx, req)
}

func (p *keepingProvider) ExportKey(_ context.Context, keyID string) (string, []byte, error) {
	if p.onExport != nil {
		if err := p.onExport(); err != nil {
			return "", nil, err
		}
	}
	return inmemURI(p, keyID), nil, nil
}

func (p *keepingProvider) DestroyKey(ctx context.Context, keyID string) error {
	if p.destroyErr != nil {
		return p.destroyErr
	}
	return p.Provider.DestroyKey(ctx, keyID)
}

// keyIDs returns the IDs of the keys the provider has, oldest first
func (p *keepingProvider) keyIDs(t *testing.T) []string {
	t.Helper()
	res, err := p.ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
	require.NoError(t, err)
	var list []string
	for _, key := range res.Keys {
		list = append(list, key.ID)
	}
	return list
}

// TestKeys_DiscardKey covers an issuer that is not made after its key was: the
// caller gets the error and no row, so nothing references the key, and it does
// not stay in its provider
func TestKeys_DiscardKey(t *testing.T) {
	t.Parallel()

	type attempt struct {
		ctx    context.Context
		cancel context.CancelFunc
		prov   *keepingProvider
		req    *ca.IssuerRequest
		parent *ca.Resolution
		// kept is the ID of the key that the provider has before the attempt
		kept string
	}
	errExport := errors.New("the provider does not answer")

	root := func(f *fixture, a *attempt) (*model.Issuer, error) {
		profile, err := pbconv.ProfileFromPb(rootProfileDef(rootProfile))
		require.NoError(f.t, err)
		a.req.Type = pb.AuthorityType_Root
		return f.keys.NewRootIssuer(a.ctx, a.req, rootProfile, profile)
	}
	signed := func(f *fixture, a *attempt) (*model.Issuer, error) {
		return f.keys.NewSignedIssuer(a.ctx, a.req, a.parent)
	}
	pending := func(f *fixture, a *attempt) (*model.Issuer, error) {
		return f.keys.NewPendingIssuer(a.ctx, a.req)
	}

	badRequest := func(a *attempt) {
		a.req.Extensions = []csr.X509Extension{{ID: csr.OID{1, 2, 3}}}
	}
	noExport := func(a *attempt) {
		a.prov.onExport = func() error { return errExport }
	}
	requestEnds := func(a *attempt) {
		a.prov.onExport = func() error {
			a.cancel()
			return nil
		}
	}
	noProfile := func(a *attempt) {
		a.parent.ProfileName = "gone"
	}
	badConfig := func(a *attempt) {
		a.req.Config = &pb.IssuerConfig{AiaURL: "\xff"}
	}

	for _, tc := range []struct {
		name  string
		make  func(f *fixture, a *attempt) (*model.Issuer, error)
		fail  func(a *attempt)
		err   string
		cause error
	}{
		{
			name: "root: certificate request",
			make: root,
			fail: badRequest,
			err:  "value or content is required",
		},
		{
			name:  "root: export",
			make:  root,
			fail:  noExport,
			err:   "failed to export key",
			cause: errExport,
		},
		{
			name:  "root: signature",
			make:  root,
			fail:  requestEnds,
			err:   "sign request",
			cause: context.Canceled,
		},
		{
			name: "root: settings",
			make: root,
			fail: badConfig,
			err:  "invalid UTF-8",
		},
		{
			name: "signed: certificate request",
			make: signed,
			fail: badRequest,
			err:  "value or content is required",
		},
		{
			name:  "signed: export",
			make:  signed,
			fail:  noExport,
			err:   "unable to export key",
			cause: errExport,
		},
		{
			name: "signed: refused by the parent",
			make: signed,
			fail: noProfile,
			err:  "unable to sign issuer certificate: unsupported profile: gone",
		},
		{
			name:  "signed: signature",
			make:  signed,
			fail:  requestEnds,
			err:   "unable to sign issuer certificate",
			cause: context.Canceled,
		},
		{
			name: "signed: settings",
			make: signed,
			fail: badConfig,
			err:  "invalid UTF-8",
		},
		{
			name: "pending: certificate request",
			make: pending,
			fail: badRequest,
			err:  "value or content is required",
		},
		{
			name:  "pending: export",
			make:  pending,
			fail:  noExport,
			err:   "unable to export key",
			cause: errExport,
		},
		{
			name: "pending: settings",
			make: pending,
			fail: badConfig,
			err:  "invalid UTF-8",
		},
	} {
		// newAttempt returns a request that succeeds, for a provider that has
		// the key of another issuer with the label
		newAttempt := func(t *testing.T) (*fixture, *attempt) {
			f := newFixture(t)
			org := xdbID(1)
			f.org(org)
			parent, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: caProfile, IssuerLabel: rootLabel})
			require.NoError(t, err)
			prov := &keepingProvider{Provider: inmemcrypto.NewProvider()}
			kp, err := ca.NewKeyProvider("kms", "", prov, nil, nil)
			require.NoError(t, err)
			a := &attempt{
				prov:   prov,
				parent: new(*parent),
				req: &ca.IssuerRequest{
					OrgID:    org,
					Label:    "NEW",
					Type:     pb.AuthorityType_Issuing,
					Subject:  &csr.X509Subject{CommonName: "New CA"},
					Provider: kp,
				},
			}
			a.ctx, a.cancel = context.WithCancel(f.ctx)
			t.Cleanup(a.cancel)
			_, err = tc.make(f, a)
			require.NoError(t, err)
			ids := prov.keyIDs(t)
			require.Len(t, ids, 1, "the key of an issuer that is made stays")
			a.kept = ids[0]
			return f, a
		}
		check := func(t *testing.T, a *attempt, m *model.Issuer, err error) {
			t.Helper()
			require.ErrorContains(t, err, tc.err)
			if tc.cause != nil {
				assert.ErrorIs(t, err, tc.cause)
			}
			assert.Nil(t, m)
			assert.Equal(t, int32(2), a.prov.made.Load(), "the failure is after the key was made")
		}

		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f, a := newAttempt(t)
			tc.fail(a)
			m, err := tc.make(f, a)
			check(t, a, m, err)
			assert.Equal(t, []string{a.kept}, a.prov.keyIDs(t), "the key of the other issuer only")
		})
		t.Run(tc.name+", key not destroyed", func(t *testing.T) {
			t.Parallel()
			f, a := newAttempt(t)
			tc.fail(a)
			a.prov.destroyErr = errors.New("no permission to destroy")
			m, err := tc.make(f, a)
			check(t, a, m, err)
			assert.NotContains(t, err.Error(), "no permission to destroy", "the caller gets the failure of the issuer")
			ids := a.prov.keyIDs(t)
			require.Len(t, ids, 2)
			assert.Equal(t, a.kept, ids[0])
		})
	}
}

// logCapture is the log output of a test, written by every goroutine
type logCapture struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (c *logCapture) Write(p []byte) (int, error) {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.Write(p)
}

func (c *logCapture) String() string {
	c.mu.Lock()
	defer c.mu.Unlock()
	return c.buf.String()
}

// unmanagedProvider hides that the provider destroys keys
type unmanagedProvider struct {
	cryptoprov.Provider
}

// TestKeys_DiscardKey_Log covers a key that cannot be removed: the log names
// it, for the operator to remove. It is not parallel: the log formatter is
// process-wide.
func TestKeys_DiscardKey_Log(t *testing.T) {
	for _, tc := range []struct {
		name    string
		managed bool
		err     string
	}{
		{
			name:    "not destroyed",
			managed: true,
			err:     "no permission to destroy",
		},
		{
			name: "not managed",
			err:  "key provider inmem does not manage keys",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capture := &logCapture{}
			prev := xlog.GetFormatter()
			xlog.SetFormatter(xlog.NewStringFormatter(capture))
			t.Cleanup(func() { xlog.SetFormatter(prev) })

			f := newFixture(t)
			kept := &keepingProvider{
				Provider:   inmemcrypto.NewProvider(),
				destroyErr: errors.New("no permission to destroy"),
			}
			var prov cryptoprov.Provider = kept
			if !tc.managed {
				prov = &unmanagedProvider{Provider: kept}
			}
			kp, err := ca.NewKeyProvider("kms", "", prov, nil, nil)
			require.NoError(t, err)
			m, err := f.keys.NewPendingIssuer(f.ctx, &ca.IssuerRequest{
				OrgID:    xdbID(1),
				Label:    "NEW",
				Type:     pb.AuthorityType_Issuing,
				Subject:  &csr.X509Subject{CommonName: "New CA"},
				Provider: kp,
				SAN:      []string{"a..b"},
			})
			require.ErrorContains(t, err, "empty DNS label")
			assert.NotContains(t, err.Error(), tc.err)
			assert.Nil(t, m)

			res, err := kept.ListKeys(t.Context(), &cryptoprov.ListKeysRequest{})
			require.NoError(t, err)
			require.Len(t, res.Keys, 1)
			logs := capture.String()
			assert.Contains(t, logs, "reason=destroy_key")
			assert.Contains(t, logs, res.Keys[0].ID)
			assert.Contains(t, logs, "trustyca/1/0/NEW")
			assert.Contains(t, logs, tc.err)
		})
	}
}
