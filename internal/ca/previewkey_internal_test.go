package ca

import (
	"context"
	"crypto"
	"sync"
	"sync/atomic"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// previewCallers is the number of callers that ask for one key of the
// previews at once
const previewCallers = 16

// TestPreviewKeyCache_FirstUse races the first use of the keys of the
// previews: the callers of one algorithm and size get one key, which is made
// once, and each algorithm and size has its own
func TestPreviewKeyCache_FirstUse(t *testing.T) {
	t.Parallel()
	var generated atomic.Int32
	cache := &previewKeyCache{
		generate: func(ctx context.Context, algo string, size int) (crypto.Signer, error) {
			generated.Add(1)
			return newPreviewKey(ctx, algo, size)
		},
	}
	var specs []previewKeySpec
	for _, spec := range []*pb.KeySpec{
		nil,
		{
			Algo: "ECDSA",
			Size: 384,
		},
		{
			Algo: "ML-DSA",
			Size: 44,
		},
	} {
		algo, size, err := KeySpec(spec)
		require.NoError(t, err)
		specs = append(specs, previewKeySpec{
			algo: algo,
			size: size,
		})
	}
	signers := make([][]crypto.Signer, len(specs))
	errs := make([][]error, len(specs))
	start := make(chan struct{})
	var wg sync.WaitGroup
	for i, spec := range specs {
		signers[i] = make([]crypto.Signer, previewCallers)
		errs[i] = make([]error, previewCallers)
		for j := range previewCallers {
			wg.Go(func() {
				<-start
				signers[i][j], errs[i][j] = cache.signer(context.Background(), spec.algo, spec.size)
			})
		}
	}
	close(start)
	wg.Wait()

	for i, spec := range specs {
		for j := range previewCallers {
			require.NoError(t, errs[i][j], "%v", spec)
			assert.Same(t, signers[i][0], signers[i][j], "one key for %v", spec)
		}
		for k := range i {
			assert.False(t, PublicKeysEqual(signers[i][0].Public(), signers[k][0].Public()), "a key of its own for %v", spec)
		}
	}
	assert.Equal(t, int32(len(specs)), generated.Load(), "a key is made once")

	// and later callers get the same keys
	again, err := cache.signer(context.Background(), specs[0].algo, specs[0].size)
	require.NoError(t, err)
	assert.Same(t, signers[0][0], again)
	assert.Equal(t, int32(len(specs)), generated.Load())
}

// TestPreviewKeyCache_Wait covers the callers of a key that is being made: one
// whose request ends does not wait for it, the request that makes the key
// does not end the key, and a key that failed, or whose generation panicked,
// is made again
func TestPreviewKeyCache_Wait(t *testing.T) {
	t.Parallel()
	algo, size, err := KeySpec(nil)
	require.NoError(t, err)

	t.Run("request ends", func(t *testing.T) {
		t.Parallel()
		started, release := make(chan struct{}), make(chan struct{})
		var generated atomic.Int32
		cache := &previewKeyCache{
			generate: func(ctx context.Context, algo string, size int) (crypto.Signer, error) {
				generated.Add(1)
				close(started)
				<-release
				// the request that makes the key has ended, and the key is
				// the one of the process
				if err := ctx.Err(); err != nil {
					return nil, err
				}
				return newPreviewKey(ctx, algo, size)
			},
		}
		ctx, cancel := context.WithCancel(context.Background())
		var made crypto.Signer
		var madeErr error
		var wg sync.WaitGroup
		wg.Go(func() {
			made, madeErr = cache.signer(ctx, algo, size)
		})
		<-started
		cancel()

		// a caller whose request has ended leaves, the key is not made yet
		_, err := cache.signer(ctx, algo, size)
		require.ErrorIs(t, err, context.Canceled)
		// another one waits for the key
		var waited crypto.Signer
		var waitedErr error
		wg.Go(func() {
			waited, waitedErr = cache.signer(context.Background(), algo, size)
		})
		close(release)
		wg.Wait()

		require.NoError(t, madeErr, "the caller that made the key has it")
		require.NoError(t, waitedErr)
		require.NotNil(t, made)
		assert.Same(t, made, waited)
		assert.Equal(t, int32(1), generated.Load())
	})

	t.Run("failed", func(t *testing.T) {
		t.Parallel()
		failure := errors.New("no entropy")
		var generated atomic.Int32
		cache := &previewKeyCache{
			generate: func(ctx context.Context, algo string, size int) (crypto.Signer, error) {
				if generated.Add(1) == 1 {
					return nil, failure
				}
				return newPreviewKey(ctx, algo, size)
			},
		}
		_, err := cache.signer(context.Background(), algo, size)
		require.ErrorIs(t, err, failure)
		signer, err := cache.signer(context.Background(), algo, size)
		require.NoError(t, err, "a key that failed is not kept")
		assert.NotNil(t, signer)
		assert.Equal(t, int32(2), generated.Load())
	})

	t.Run("panicked", func(t *testing.T) {
		t.Parallel()
		const failure = "no key"
		started, release := make(chan struct{}), make(chan struct{})
		var generated atomic.Int32
		cache := &previewKeyCache{
			generate: func(ctx context.Context, algo string, size int) (crypto.Signer, error) {
				if generated.Add(1) == 1 {
					close(started)
					<-release
					panic(failure)
				}
				return newPreviewKey(ctx, algo, size)
			},
		}
		var wg sync.WaitGroup
		wg.Go(func() {
			assert.PanicsWithValue(t, failure, func() {
				_, _ = cache.signer(context.Background(), algo, size)
			}, "the panic is the one of the caller that made the key")
		})
		<-started
		// what the callers of the key wait for while it is made
		cache.mu.Lock()
		waited := cache.keys[previewKeySpec{
			algo: algo,
			size: size,
		}]
		cache.mu.Unlock()
		require.NotNil(t, waited)
		// and one of them
		var waiter crypto.Signer
		var waiterErr error
		wg.Go(func() {
			waiter, waiterErr = cache.signer(context.Background(), algo, size)
		})
		close(release)
		wg.Wait()

		<-waited.ready
		assert.Nil(t, waited.signer)
		require.EqualError(t, waited.err, noPreviewKeyMsg, "those who waited get an error, not a key that is nil")
		// the caller either waited, or came after and made the key
		if waiterErr != nil {
			require.EqualError(t, waiterErr, noPreviewKeyMsg)
			assert.Nil(t, waiter)
		} else {
			assert.NotNil(t, waiter)
		}
		// the entry is gone: the next caller has a key
		signer, err := cache.signer(context.Background(), algo, size)
		require.NoError(t, err, "a key whose generation panicked is not kept")
		require.NotNil(t, signer)
		assert.Equal(t, int32(2), generated.Load())
	})
}

// TestNewPreviewKey makes a key of each algorithm a request may name, and
// none of another
func TestNewPreviewKey(t *testing.T) {
	t.Parallel()
	for _, spec := range []*pb.KeySpec{
		nil,
		{
			Algo: "ECDSA",
			Size: 384,
		},
		{
			Algo: "RSA",
			Size: 2048,
		},
		{
			Algo: "ML-DSA",
			Size: 65,
		},
	} {
		algo, size, err := KeySpec(spec)
		require.NoError(t, err)
		signer, err := newPreviewKey(context.Background(), algo, size)
		require.NoError(t, err, "%v", spec)
		made := model.KeySpecOf(signer.Public())
		require.NotNil(t, made, "%v", spec)
		assert.Equal(t, algo, made.Algo)
		assert.Equal(t, int32(size), made.Size)
	}
	_, err := newPreviewKey(context.Background(), "DSA", 1024)
	require.Error(t, err)
}
