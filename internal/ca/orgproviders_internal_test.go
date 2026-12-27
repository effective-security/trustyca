package ca

import (
	"context"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

const (
	// waitLimit and waitStep are how long and how often a test waits for
	// what another goroutine does
	waitLimit = 10 * time.Second
	waitStep  = time.Millisecond
	// closeFailure is the error of a client of a test that does not close,
	// and closePanic what the Close of one panics with
	closeFailure = "the client does not close"
	closePanic   = "the client panics"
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
// it is closed, and closes as the test says; the methods it does not
// implement panic through the nil embedded interface
type closedClient struct {
	cryptoprov.Provider
	// closes counts the calls of Close, and ended those that returned
	closes atomic.Int32
	ended  atomic.Int32
	// err is what Close returns, and panics what it panics with
	err    error
	panics string
	// a client with entered blocks in Close: entered is closed when Close
	// is called, which then waits for release
	entered chan struct{}
	release chan struct{}
	enter   sync.Once
}

func (p *closedClient) Model() string { return "kp-test" }

func (p *closedClient) Close() error {
	p.closes.Add(1)
	if p.entered != nil {
		p.enter.Do(func() { close(p.entered) })
		<-p.release
	}
	if p.panics != "" {
		panic(p.panics)
	}
	p.ended.Add(1)
	return p.err
}

// blocking makes the Close of the client wait until the test releases it
func (p *closedClient) blocking() *closedClient {
	p.entered = make(chan struct{})
	p.release = make(chan struct{})
	return p
}

// retireFixture has key providers of orgs with nothing in memory, and makes
// the providers of a test. The wait of its Close for the providers ends when
// the test says so (expire), never by the clock.
type retireFixture struct {
	t *testing.T
	o *OrgKeyProviders
	// limit ends the wait of Close when it is closed
	limit chan time.Time
}

func newRetireFixture(t *testing.T, retireDelay time.Duration) *retireFixture {
	t.Helper()
	dp, err := dataprotection.NewSymmetric([]byte("retire-fixture"))
	require.NoError(t, err)
	o, err := NewOrgKeyProviders(noRows{}, dp, OrgKeyProvidersConfig{RetireDelay: retireDelay})
	require.NoError(t, err)
	f := &retireFixture{
		t:     t,
		o:     o,
		limit: make(chan time.Time),
	}
	o.after = func(time.Duration) <-chan time.Time {
		return f.limit
	}
	// every test closes the providers itself, with what it expects of it
	t.Cleanup(func() { _ = o.Close() })
	return f
}

// provider returns a key provider of a row of the test, over the client
func (f *retireFixture) provider(id uint64, client *closedClient) *KeyProvider {
	return &KeyProvider{
		RowID:    id,
		Provider: client,
	}
}

// inMemory puts a provider of the row into memory
func (f *retireFixture) inMemory(id uint64, client *closedClient) *KeyProvider {
	kp := f.provider(id, client)
	f.o.loaded.Add(id, kp)
	return kp
}

// retired returns a provider of the row that left the memory and waits to
// be closed
func (f *retireFixture) retired(id uint64, client *closedClient) *retiredProvider {
	f.t.Helper()
	kp := f.inMemory(id, client)
	require.True(f.t, f.o.loaded.Remove(id))
	f.o.retiringMu.Lock()
	defer f.o.retiringMu.Unlock()
	r := f.o.retiring[kp]
	require.NotNil(f.t, r)
	return r
}

// waiting returns the retired providers that are not closed yet
func (f *retireFixture) waiting() []*retiredProvider {
	f.o.retiringMu.Lock()
	defer f.o.retiringMu.Unlock()
	list := make([]*retiredProvider, 0, len(f.o.retiring))
	for _, r := range f.o.retiring {
		list = append(list, r)
	}
	return list
}

// close runs Close on a goroutine of its own and returns the channel of
// what it returns
func (f *retireFixture) close() <-chan error {
	done := make(chan error, 1)
	go func() {
		done <- f.o.Close()
	}()
	return done
}

// requireEnded waits until the Close of every client has returned, once
func requireEnded(t *testing.T, clients ...*closedClient) {
	t.Helper()
	require.Eventually(t, func() bool {
		for _, client := range clients {
			if client.ended.Load() != 1 {
				return false
			}
		}
		return true
	}, waitLimit, waitStep)
	for _, client := range clients {
		assert.Equal(t, int32(1), client.closes.Load())
	}
}

// requireOpen waits until Close has found every provider closed but the
// number that do not close, and requires that it has not returned
func (f *retireFixture) requireOpen(done <-chan error, open int32) {
	f.t.Helper()
	require.Eventually(f.t, func() bool {
		return f.o.unclosed.Load() == open
	}, waitLimit, waitStep)
	requireRunning(f.t, done)
}

// requireRunning requires that Close has not returned
func requireRunning(t *testing.T, done <-chan error) {
	t.Helper()
	select {
	case err := <-done:
		require.Fail(t, "Close returned", "%v", err)
	default:
	}
}

// rowError is the error of the provider of a row that did not close
func rowError(id uint64, cause string) string {
	return "unable to close key provider " + xdb.IDString(id) + ": " + cause
}

// TestOrgKeyProviders_CloseRetired covers the retired providers at Close:
// those that wait for their time are closed at once and their timers are
// stopped, so each provider is closed once, and nothing is kept afterwards
func TestOrgKeyProviders_CloseRetired(t *testing.T) {
	t.Parallel()
	f := newRetireFixture(t, time.Hour)
	o := f.o
	inMemoryClient, notKeptClient, removedClient := new(closedClient), new(closedClient), new(closedClient)
	inMemory := f.inMemory(1, inMemoryClient)
	notKept := f.provider(2, notKeptClient)
	o.retire(notKept.RowID, notKept)
	removed := f.retired(3, removedClient)

	assert.False(t, inMemory.Retired())
	assert.True(t, notKept.Retired())
	assert.True(t, removed.kp.Retired())
	waiting := f.waiting()
	require.Len(t, waiting, 2, "the retired providers wait for their time")
	for _, client := range []*closedClient{inMemoryClient, notKeptClient, removedClient} {
		assert.Zero(t, client.closes.Load())
	}

	require.NoError(t, o.Close())
	assert.True(t, inMemory.Retired())
	requireEnded(t, inMemoryClient, notKeptClient, removedClient)
	for _, r := range waiting {
		assert.False(t, r.timer.Stop(), "Close stopped the timer")
	}
	assert.Empty(t, f.waiting())
	assert.Zero(t, o.loaded.Len())

	// a timer that fired while Close ran finds its provider closed
	o.closeRetired(removed)
	assert.Equal(t, int32(1), removedClient.closes.Load())

	// nothing retires a provider after Close; one that were is closed at
	// once, and kept nowhere
	lateClient := new(closedClient)
	late := f.provider(4, lateClient)
	o.retire(late.RowID, late)
	assert.True(t, late.Retired())
	requireEnded(t, lateClient)
	assert.Empty(t, f.waiting())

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
	f := newRetireFixture(t, time.Millisecond)
	client := new(closedClient)
	kp := f.inMemory(1, client)
	f.o.loaded.Purge()
	require.True(t, kp.Retired())
	require.Eventually(t, func() bool {
		return client.ended.Load() == 1 && len(f.waiting()) == 0
	}, waitLimit, waitStep)

	require.NoError(t, f.o.Close())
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
		return kp.Retired() && client.ended.Load() == 1 && o.loaded.Len() == 0
	}, waitLimit, waitStep, "no lookup asked for the provider")
}

// TestOrgKeyProviders_Close_Blocked covers providers whose Close does not
// return, as the one of a provider of xpki that waits for a request without
// an answer: Close closes the others meanwhile, waits for its limit and no
// longer, and returns an error that names the rows that are left behind,
// still closing. The process can end: nothing waits for them.
func TestOrgKeyProviders_Close_Blocked(t *testing.T) {
	t.Parallel()
	f := newRetireFixture(t, time.Hour)
	stuck := new(closedClient).blocking()
	stuckRetired := new(closedClient).blocking()
	first, second, third := new(closedClient), new(closedClient), new(closedClient)
	f.inMemory(1, first)
	f.inMemory(2, stuck)
	f.retired(3, second)
	f.retired(4, stuckRetired)
	f.inMemory(5, third)

	done := f.close()
	<-stuck.entered
	<-stuckRetired.entered
	requireEnded(t, first, second, third)
	f.requireOpen(done, 2)
	// the limit of the wait
	close(f.limit)
	err := <-done
	require.Error(t, err)
	assert.ErrorIs(t, err, ErrCloseTimeout)
	assert.ErrorContains(t, err, rowError(2, ErrCloseTimeout.Error()))
	assert.ErrorContains(t, err, rowError(4, ErrCloseTimeout.Error()))
	for _, id := range []uint64{1, 3, 5} {
		assert.NotContains(t, err.Error(), xdb.IDString(id)+":", "row %d closed", id)
	}
	assert.Zero(t, stuck.ended.Load())
	assert.Equal(t, err, f.o.Close(), "a later call does not wait again")
	_, lerr := f.o.byID(t.Context(), 1, 1)
	assert.ErrorIs(t, lerr, ErrOrgKeyProvidersClosed)

	// what was left behind ends when its provider answers
	assert.Equal(t, int32(2), f.o.unclosed.Load())
	close(stuck.release)
	close(stuckRetired.release)
	requireEnded(t, stuck, stuckRetired)
	require.Eventually(t, func() bool {
		return f.o.unclosed.Load() == 0
	}, waitLimit, waitStep)
}

// TestOrgKeyProviders_Close_Limit covers the limit of Close with the clock:
// CloseTimeout is how long it waits for a provider that does not close
func TestOrgKeyProviders_Close_Limit(t *testing.T) {
	t.Parallel()
	dp, err := dataprotection.NewSymmetric([]byte("retire-fixture"))
	require.NoError(t, err)
	for _, tc := range []struct {
		name  string
		limit time.Duration
		exp   time.Duration
	}{
		{
			name: "default",
			exp:  DefaultCloseTimeout,
		},
		{
			name:  "negative",
			limit: -time.Second,
			exp:   DefaultCloseTimeout,
		},
		{
			name:  "set",
			limit: 20 * time.Millisecond,
			exp:   20 * time.Millisecond,
		},
	} {
		o, err := NewOrgKeyProviders(noRows{}, dp, OrgKeyProvidersConfig{CloseTimeout: tc.limit})
		require.NoError(t, err, tc.name)
		assert.Equal(t, tc.exp, o.cfg.CloseTimeout, tc.name)
		if tc.limit <= 0 {
			require.NoError(t, o.Close(), tc.name)
			continue
		}
		// with the clock of the process
		stuck := new(closedClient).blocking()
		o.loaded.Add(1, &KeyProvider{
			RowID:    1,
			Provider: stuck,
		})
		err = o.Close()
		assert.ErrorIs(t, err, ErrCloseTimeout, tc.name)
		assert.EqualError(t, err, rowError(1, ErrCloseTimeout.Error()), tc.name)
		close(stuck.release)
		requireEnded(t, stuck)
	}
}

// TestOrgKeyProviders_Close_TimerClosing covers a retired provider whose
// timer fired just before Close: the timer is closing it, and Close waits
// for that close and returns its error
func TestOrgKeyProviders_Close_TimerClosing(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		// expire ends the wait of Close before the provider is closed
		expire bool
		exp    string
	}{
		{
			name: "closes with an error",
			exp:  rowError(1, closeFailure),
		},
		{
			name:   "does not close in time",
			expire: true,
			exp:    rowError(1, ErrCloseTimeout.Error()),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newRetireFixture(t, time.Hour)
			claimed := new(closedClient).blocking()
			claimed.err = errors.New(closeFailure)
			other := new(closedClient)
			r := f.retired(1, claimed)
			f.inMemory(2, other)
			// the timer of the provider fires: its callback is in the Close
			// of the provider when the providers are closed
			fired := make(chan struct{})
			go func() {
				defer close(fired)
				f.o.closeRetired(r)
			}()
			<-claimed.entered

			done := f.close()
			requireEnded(t, other)
			f.requireOpen(done, 1)
			if tc.expire {
				close(f.limit)
			} else {
				close(claimed.release)
			}
			err := <-done
			assert.EqualError(t, err, tc.exp)
			if tc.expire {
				assert.ErrorIs(t, err, ErrCloseTimeout)
				close(claimed.release)
			}
			<-fired
			requireEnded(t, claimed)
			assert.Equal(t, err, f.o.Close())
		})
	}
}

// TestOrgKeyProviders_Close_Errors covers several providers that fail to
// close, and one whose Close panics: every provider is closed, the error has
// each failure with the ID of its row, and a later call returns the same
// error
func TestOrgKeyProviders_Close_Errors(t *testing.T) {
	t.Parallel()
	f := newRetireFixture(t, time.Hour)
	clients := make([]*closedClient, 6)
	for i := range clients {
		clients[i] = new(closedClient)
	}
	clients[1].err = errors.New(closeFailure)
	clients[2].panics = closePanic
	clients[4].err = errors.New(closeFailure)
	for i, client := range clients {
		id := uint64(i + 1)
		// in memory and retired by turns
		if i%2 == 0 {
			f.inMemory(id, client)
		} else {
			f.retired(id, client)
		}
	}

	var err error
	require.NotPanics(t, func() {
		err = f.o.Close()
	})
	require.Error(t, err)
	assert.ErrorContains(t, err, rowError(2, closeFailure))
	assert.ErrorContains(t, err, rowError(5, closeFailure))
	assert.ErrorContains(t, err, rowError(3, "the close of the provider panicked: "+closePanic))
	for _, id := range []uint64{1, 4, 6} {
		assert.NotContains(t, err.Error(), xdb.IDString(id)+":", "row %d closed", id)
	}
	for i, client := range clients {
		assert.Equal(t, int32(1), client.closes.Load(), "client %d", i)
	}
	assert.NotErrorIs(t, err, ErrCloseTimeout)
	assert.Equal(t, err, f.o.Close(), "a later call returns the error")

	// the panic of a provider that its timer closes is logged, and ends
	// nothing
	late := f.provider(7, &closedClient{panics: closePanic})
	require.NotPanics(t, func() {
		closeProvider(late.Provider)
	})
}
