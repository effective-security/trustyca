package ca

import (
	"context"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// noRows is a store that no test of this file reads
type noRows struct{}

func (noRows) GetKeyProvider(context.Context, uint64, uint64) (*model.KeyProvider, error) {
	return nil, errors.New("not read")
}

func (noRows) GetOrgKeyProviders(context.Context, uint64) (model.KeyProviderSlice, error) {
	return nil, errors.New("not read")
}

// closedClient is the client of a key provider that counts how many times
// it is closed; the methods it does not implement panic through the nil
// embedded interface
type closedClient struct {
	cryptoprov.Provider
	closes atomic.Int32
}

func (p *closedClient) Model() string { return "kp-test" }

func (p *closedClient) Close() error {
	p.closes.Add(1)
	return nil
}

// retireFixture returns key providers of orgs with nothing in memory, and
// makes the providers of a test
func retireFixture(t *testing.T, retireDelay time.Duration) (*OrgKeyProviders, func(id uint64) (*KeyProvider, *closedClient)) {
	t.Helper()
	dp, err := dataprotection.NewSymmetric([]byte("retire-fixture"))
	require.NoError(t, err)
	o, err := NewOrgKeyProviders(noRows{}, dp, OrgKeyProvidersConfig{RetireDelay: retireDelay})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, o.Close()) })
	return o, func(id uint64) (*KeyProvider, *closedClient) {
		client := new(closedClient)
		return &KeyProvider{
			RowID:    id,
			Provider: client,
		}, client
	}
}

// timers returns the timers of the retired providers that are still open
func (o *OrgKeyProviders) timers() []*time.Timer {
	o.retiringMu.Lock()
	defer o.retiringMu.Unlock()
	list := make([]*time.Timer, 0, len(o.retiring))
	for _, timer := range o.retiring {
		list = append(list, timer)
	}
	return list
}

// TestOrgKeyProviders_CloseRetired covers the retired providers at Close:
// those that wait for their time are closed at once and their timers are
// stopped, so each provider is closed once, and one that is retired
// afterwards is closed at once
func TestOrgKeyProviders_CloseRetired(t *testing.T) {
	t.Parallel()
	o, provider := retireFixture(t, time.Hour)
	inMemory, inMemoryClient := provider(1)
	o.loaded.Add(inMemory.RowID, inMemory)
	notKept, notKeptClient := provider(2)
	o.retire(notKept.RowID, notKept)
	removed, removedClient := provider(3)
	o.loaded.Add(removed.RowID, removed)
	require.True(t, o.loaded.Remove(removed.RowID))

	assert.False(t, inMemory.Retired())
	assert.True(t, notKept.Retired())
	assert.True(t, removed.Retired())
	timers := o.timers()
	require.Len(t, timers, 2, "the retired providers wait for their time")
	for _, client := range []*closedClient{inMemoryClient, notKeptClient, removedClient} {
		assert.Zero(t, client.closes.Load())
	}

	require.NoError(t, o.Close())
	assert.True(t, inMemory.Retired())
	for _, client := range []*closedClient{inMemoryClient, notKeptClient, removedClient} {
		assert.Equal(t, int32(1), client.closes.Load())
	}
	for _, timer := range timers {
		assert.False(t, timer.Stop(), "Close stopped the timer")
	}
	assert.Empty(t, o.timers())
	assert.Zero(t, o.loaded.Len())

	// a timer that fired while Close ran finds its provider taken
	o.closeRetired(notKept)
	assert.Equal(t, int32(1), notKeptClient.closes.Load())

	// nothing closes a provider later: one that is retired now is closed
	late, lateClient := provider(4)
	o.retire(late.RowID, late)
	assert.True(t, late.Retired())
	assert.Equal(t, int32(1), lateClient.closes.Load())
	assert.Empty(t, o.timers())

	// and the memory keeps none
	o.loaded.Add(inMemory.RowID, inMemory)
	assert.Zero(t, o.loaded.Len())
	_, err := o.byID(t.Context(), 1, inMemory.RowID)
	assert.ErrorIs(t, err, ErrOrgKeyProvidersClosed)
}

// TestOrgKeyProviders_RetireTimer covers a retired provider whose time comes
// before Close: its timer closes it, and Close does not close it again
func TestOrgKeyProviders_RetireTimer(t *testing.T) {
	t.Parallel()
	o, provider := retireFixture(t, time.Millisecond)
	kp, client := provider(1)
	o.loaded.Add(kp.RowID, kp)
	o.loaded.Purge()
	require.True(t, kp.Retired())
	require.Eventually(t, func() bool {
		return client.closes.Load() == 1 && len(o.timers()) == 0
	}, 10*time.Second, time.Millisecond)

	require.NoError(t, o.Close())
	assert.Equal(t, int32(1), client.closes.Load())
}

// TestOrgKeyProviders_Expired covers a provider whose time in memory ends:
// the memory removes it on its own, which retires it, and it is closed after
// the delay
func TestOrgKeyProviders_Expired(t *testing.T) {
	t.Parallel()
	dp, err := dataprotection.NewSymmetric([]byte("retire-fixture"))
	require.NoError(t, err)
	o, err := NewOrgKeyProviders(noRows{}, dp, OrgKeyProvidersConfig{
		TTL:         10 * time.Millisecond,
		RetireDelay: time.Millisecond,
	})
	require.NoError(t, err)
	t.Cleanup(func() { assert.NoError(t, o.Close()) })
	client := new(closedClient)
	kp := &KeyProvider{
		RowID:    1,
		Provider: client,
	}
	o.loaded.Add(kp.RowID, kp)
	require.Eventually(t, func() bool {
		return kp.Retired() && client.closes.Load() == 1 && o.loaded.Len() == 0
	}, 10*time.Second, time.Millisecond, "no lookup asked for the provider")
}
