package ca_test

import (
	"context"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/inmemcrypto"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
	"google.golang.org/grpc/status"
)

// statedProvider is a provider that keeps its keys and refuses to destroy
// one, as a KMS does for a key whose destruction is scheduled: it describes
// its keys with the state of the test
type statedProvider struct {
	*keepingProvider
	state cryptoprov.KeyState
	// err is the answer to a request for the state; nil answers it
	err error
}

func (p *statedProvider) KeyInfo(ctx context.Context, keyID string, fields cryptoprov.KeyFields) (*cryptoprov.KeyInfo, error) {
	if p.err != nil {
		return nil, p.err
	}
	ki, err := p.keepingProvider.KeyInfo(ctx, keyID, fields)
	if err != nil {
		return nil, err
	}
	ki.State = p.state
	return ki, nil
}

// TestKeys_Destroy covers what Destroy answers for the key of an issuer: no
// error when the provider has the key no more, whether this call removed it,
// an earlier one did or the provider is to remove it, and an error when the
// key is still there, which the caller tells from a provider that removes
// no keys
func TestKeys_Destroy(t *testing.T) {
	t.Parallel()
	refused := errors.New("no permission to destroy")
	newKept := func() *keepingProvider {
		return &keepingProvider{Provider: inmemcrypto.NewProvider()}
	}

	t.Run("removed", func(t *testing.T) {
		t.Parallel()
		kept := newKept()
		f := newFixtureOver(t, kept)
		root := f.root(xdbID(1), xdb.ID(0), rootLabel, nil)
		require.Len(t, kept.keyIDs(t), 1)

		require.NoError(t, f.keys.Destroy(f.ctx, root))
		assert.Empty(t, kept.keyIDs(t))

		// again: the key is not there any more, which is what was asked
		require.NoError(t, f.keys.Destroy(f.ctx, root))
	})

	t.Run("refused", func(t *testing.T) {
		t.Parallel()
		kept := newKept()
		f := newFixtureOver(t, kept)
		root := f.root(xdbID(1), xdb.ID(0), rootLabel, nil)
		kept.destroyErr = refused

		err := f.keys.Destroy(f.ctx, root)
		require.ErrorIs(t, err, refused)
		assert.NotErrorIs(t, err, ca.ErrKeysNotManaged)
		assert.Len(t, kept.keyIDs(t), 1, "the key is still there")
	})

	for _, tc := range []struct {
		state cryptoprov.KeyState
		gone  bool
	}{
		{state: cryptoprov.KeyStatePendingDeletion, gone: true},
		{state: cryptoprov.KeyStateDestroyed, gone: true},
		{state: cryptoprov.KeyStateEnabled},
		{state: cryptoprov.KeyStateDisabled},
		{state: cryptoprov.KeyStateUnavailable},
	} {
		t.Run("refused, "+string(tc.state), func(t *testing.T) {
			t.Parallel()
			kept := newKept()
			prov := &statedProvider{keepingProvider: kept, state: tc.state}
			f := newFixtureOver(t, prov)
			root := f.root(xdbID(1), xdb.ID(0), rootLabel, nil)
			kept.destroyErr = refused

			err := f.keys.Destroy(f.ctx, root)
			if tc.gone {
				assert.NoError(t, err, "the provider has the key no more, or is to remove it")
				return
			}
			assert.ErrorIs(t, err, refused)
		})
	}

	// the provider refuses to schedule the key again, and its state says
	// whether it is gone: while the state cannot be read for a reason that may
	// pass, the refusal is no answer either
	invalidState := status.Error(codes.FailedPrecondition, "the key is scheduled for destruction")
	for _, tc := range []struct {
		name    string
		err     error
		refused bool
	}{
		{"unavailable", status.Error(codes.Unavailable, "try again"), false},
		{"timeout", context.DeadlineExceeded, false},
		{"no permission", status.Error(codes.PermissionDenied, "no permission to describe"), true},
	} {
		t.Run("refused, state not read: "+tc.name, func(t *testing.T) {
			t.Parallel()
			kept := newKept()
			prov := &statedProvider{keepingProvider: kept, err: tc.err}
			f := newFixtureOver(t, prov)
			root := f.root(xdbID(1), xdb.ID(0), rootLabel, nil)
			kept.destroyErr = invalidState

			err := f.keys.Destroy(f.ctx, root)
			require.ErrorContains(t, err, invalidState.Error())
			reason, refuses := ca.ProviderRefusal(err)
			assert.Equal(t, tc.refused, refuses)
			if tc.refused {
				assert.Equal(t, codes.FailedPrecondition.String(), reason, "of the removal, not of the state")
			} else {
				assert.ErrorIs(t, err, tc.err, "the log has why the state is not known")
			}
		})
	}

	t.Run("not managed", func(t *testing.T) {
		t.Parallel()
		kept := newKept()
		f := newFixtureOver(t, &unmanagedProvider{Provider: kept})
		root := f.root(xdbID(1), xdb.ID(0), rootLabel, nil)

		err := f.keys.Destroy(f.ctx, root)
		require.ErrorIs(t, err, ca.ErrKeysNotManaged)
		assert.EqualError(t, err, "key provider inmem does not manage keys")
		assert.Len(t, kept.keyIDs(t), 1, "the key is left with the provider")
	})

	t.Run("software key", func(t *testing.T) {
		t.Parallel()
		f := newFixture(t)
		root := f.root(xdbID(1), xdb.ID(0), rootLabel, nil)
		require.False(t, ca.IsKeyURI(root.KeyID))
		assert.NoError(t, f.keys.Destroy(f.ctx, root))
	})
}
