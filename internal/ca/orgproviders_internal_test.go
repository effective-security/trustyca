package ca

import (
	"bytes"
	"cmp"
	"context"
	"fmt"
	"strings"
	"sync"
	"sync/atomic"
	"testing"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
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
	// panicText is the error of a client whose Close panicked, before the Go
	// type of the value of the panic
	panicText = "the close of the provider panicked with a value of type "
	// loadOrg is the org of the rows of a test that loads providers, and
	// loadSecret stands for what a row and a client hold and no error and no
	// log line may have
	loadOrg    = 7
	loadSecret = "do-not-show-this-external-id"
	// logRepo and logPackage name the logger of the package, for a test
	// that reads its DEBUG lines
	logRepo    = "github.com/effective-security/trustyca/internal"
	logPackage = "ca"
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
	panics any
	// nameless makes the client panic when it is asked for its model
	nameless bool
	// a client with entered blocks in Close: entered is closed when Close
	// is called, which then waits for release
	entered chan struct{}
	release chan struct{}
	enter   sync.Once
}

func (p *closedClient) Model() string {
	if p.nameless {
		panic("the client has no model")
	}
	return "kp-test"
}

func (p *closedClient) Close() error {
	p.closes.Add(1)
	if p.entered != nil {
		p.enter.Do(func() { close(p.entered) })
		<-p.release
	}
	if p.panics != nil {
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
	// mu guards what follows, of the providers that the test loads from
	// rows (row, open)
	mu sync.Mutex
	// opened are the clients that were loaded, in their order
	opened []*closedClient
	// with gate the next load waits: entering is closed when it is asked for
	// its client, which it returns when gate is closed
	gate     chan struct{}
	entering chan struct{}
	// next is the client that the next load returns, a new one without it,
	// failNext the error that it fails with in the place of a client, and
	// panicNext what it panics with
	next      *closedClient
	failNext  error
	panicNext any
	// afters counts how many times Close asked for the end of its wait
	afters atomic.Int32
}

func newRetireFixture(t *testing.T, retireDelay time.Duration) *retireFixture {
	t.Helper()
	dp, err := dataprotection.NewSymmetric([]byte("retire-fixture"))
	require.NoError(t, err)
	f := &retireFixture{
		t:     t,
		limit: make(chan time.Time),
	}
	f.o, err = NewOrgKeyProviders(noRows{}, dp, OrgKeyProvidersConfig{
		RetireDelay: retireDelay,
		Load:        f.open,
	})
	require.NoError(t, err)
	o := f.o
	o.after = func(time.Duration) <-chan time.Time {
		f.afters.Add(1)
		return f.limit
	}
	// every test closes the providers itself, with what it expects of it;
	// after a test that failed, Close may wait for a load that it left
	t.Cleanup(func() {
		select {
		case <-f.close():
		case <-time.After(waitLimit):
		}
	})
	return f
}

// open is the Load of the configuration: it returns a client, after the
// test lets it when the load is held (hold)
func (f *retireFixture) open(cryptoprov.TokenConfig, *cryptoprov.Credentials) (cryptoprov.Provider, error) {
	f.mu.Lock()
	gate, entering := f.gate, f.entering
	client, err, panics := cmp.Or(f.next, new(closedClient)), f.failNext, f.panicNext
	f.gate, f.entering, f.next, f.failNext, f.panicNext = nil, nil, nil, nil, nil
	f.mu.Unlock()
	if gate != nil {
		close(entering)
		<-gate
	}
	if panics != nil {
		panic(panics)
	}
	if err != nil {
		return nil, err
	}
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opened = append(f.opened, client)
	return client, nil
}

// loads returns the number of the loads that are on their way
func (f *retireFixture) loads() int {
	f.o.retiringMu.Lock()
	defer f.o.retiringMu.Unlock()
	return len(f.o.loading)
}

// returns runs a call that must not wait, and returns its error
func (f *retireFixture) returns(name string, call func() error) error {
	f.t.Helper()
	done := make(chan error, 1)
	go func() {
		done <- call()
	}()
	select {
	case err := <-done:
		return err
	case <-time.After(waitLimit):
		require.Fail(f.t, "the call waits", name)
		return nil
	}
}

// loadResult is what a load of a test returned: a lookup its provider, a
// Refresh none
type loadResult struct {
	kp  *KeyProvider
	err error
}

// loader returns the call that loads the provider of row 1: a lookup that
// read the row, or a Refresh with a newer row over the provider of the row,
// which the fixture loads first
func (f *retireFixture) loader(refresh bool) func() (*KeyProvider, error) {
	f.t.Helper()
	o, ctx := f.o, f.t.Context()
	started := time.Now().Add(-time.Hour)
	row := f.row(1, started)
	lookup := func() (*KeyProvider, error) {
		return o.load(ctx, o.generation(loadOrg), row)
	}
	if !refresh {
		return lookup
	}
	_, err := lookup()
	require.NoError(f.t, err)
	newer := f.row(1, started.Add(time.Second))
	return func() (*KeyProvider, error) {
		return nil, o.Refresh(ctx, newer)
	}
}

// start runs a load on a goroutine of its own, and returns the channel of
// what it returns
func (f *retireFixture) start(call func() (*KeyProvider, error)) <-chan loadResult {
	result := make(chan loadResult, 1)
	go func() {
		var res loadResult
		res.kp, res.err = call()
		result <- res
	}()
	return result
}

// holdEnd makes the next load wait when its provider is in memory or
// retired, before the load ends: it returns the channel that is closed when
// the load is there, and what lets it go on, which the end of the test calls
// too. No load may be on its way when it is called.
func (f *retireFixture) holdEnd() (entered <-chan struct{}, release func()) {
	in, out := make(chan struct{}), make(chan struct{})
	var hold, free sync.Once
	f.o.held = func() {
		hold.Do(func() {
			close(in)
			<-out
		})
	}
	release = func() {
		free.Do(func() { close(out) })
	}
	f.t.Cleanup(release)
	return in, release
}

// hold makes the next load wait for its client: it returns the channel that
// is closed when the load asks for it, and the one that the test closes to
// let it go on
func (f *retireFixture) hold() (entering <-chan struct{}, gate chan<- struct{}) {
	f.mu.Lock()
	defer f.mu.Unlock()
	f.gate, f.entering = make(chan struct{}), make(chan struct{})
	return f.entering, f.gate
}

// clients returns the clients that were loaded until now
func (f *retireFixture) clients() []*closedClient {
	f.mu.Lock()
	defer f.mu.Unlock()
	return append([]*closedClient{}, f.opened...)
}

// row returns an Active row of a key provider of loadOrg that signs in as a
// role, with the version
func (f *retireFixture) row(id uint64, version time.Time) *model.KeyProvider {
	f.t.Helper()
	row := &model.KeyProvider{
		ID:         xdb.NewID(id),
		OrgID:      xdb.NewID(loadOrg),
		Name:       "kms",
		Cloud:      pb.KeyProviderCloud_AWS,
		Status:     pb.KeyProviderStatus_Active,
		ExternalID: loadSecret,
		UpdatedAt:  xdb.UTC(version),
	}
	require.NoError(f.t, row.SetConfig(&model.KeyProviderConfig{
		Region:  "us-east-1",
		RoleARN: "arn:aws:iam::123456789012:role/trustyca",
	}))
	return row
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

// closeWaiting runs Close as close does, and returns when it has listed the
// loads on their way and waits for them: a load that ends from then on ends
// while Close waits, not before it looked
func (f *retireFixture) closeWaiting() <-chan error {
	f.t.Helper()
	done := f.close()
	require.Eventually(f.t, func() bool {
		return f.afters.Load() == 1
	}, waitLimit, waitStep)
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

// unclosed returns the number of the retired providers whose close has not
// ended, as it is under the lock with which it changes
func (f *retireFixture) unclosed() int {
	f.o.retiringMu.Lock()
	defer f.o.retiringMu.Unlock()
	return f.o.unclosed
}

// drained reports whether Close has taken its last list of providers
func (f *retireFixture) drained() bool {
	f.o.retiringMu.Lock()
	defer f.o.retiringMu.Unlock()
	return f.o.drained
}

// requireOpen waits until Close has found every provider closed but the
// number that do not close, and requires that it has not returned
func (f *retireFixture) requireOpen(done <-chan error, open int) {
	f.t.Helper()
	require.Eventually(f.t, func() bool {
		return f.unclosed() == open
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
	assert.Equal(t, 2, f.unclosed())
	close(stuck.release)
	close(stuckRetired.release)
	requireEnded(t, stuck, stuckRetired)
	require.Eventually(t, func() bool {
		return f.unclosed() == 0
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
	assert.ErrorContains(t, err, rowError(3, panicText+"string"))
	assert.NotContains(t, err.Error(), closePanic, "the value of the panic")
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
		closeProvider(f.row(7, time.Now()), late.Provider)
	})
}

// TestOrgKeyProviders_Close_Loading covers a lookup and a Refresh that are
// loading a provider when the key providers are closed, and hold the lock of
// the loads meanwhile: Close does not wait for that lock. It waits for the
// load for its limit and no longer, and names the row of one that it leaves
// behind. Whenever the load ends, its provider is closed once, is not in
// memory and is not returned.
func TestOrgKeyProviders_Close_Loading(t *testing.T) {
	t.Parallel()
	started := time.Now().Add(-time.Hour)
	for _, tc := range []struct {
		name string
		// refresh loads by Refresh, over a provider in memory
		refresh bool
		// late ends the load after the limit of Close
		late bool
	}{
		{
			name: "a lookup that ends in time",
		},
		{
			name: "a lookup that ends late",
			late: true,
		},
		{
			name:    "a Refresh that ends in time",
			refresh: true,
		},
		{
			name:    "a Refresh that ends late",
			refresh: true,
			late:    true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newRetireFixture(t, time.Hour)
			o := f.o
			row := f.row(1, started)
			if tc.refresh {
				former, err := o.load(t.Context(), o.generation(loadOrg), row)
				require.NoError(t, err)
				require.False(t, former.Retired())
				row = f.row(1, started.Add(time.Second))
			}
			entering, gate := f.hold()
			type loaded struct {
				kp  *KeyProvider
				err error
			}
			result := make(chan loaded, 1)
			go func() {
				var res loaded
				if tc.refresh {
					res.err = o.Refresh(t.Context(), row)
				} else {
					res.kp, res.err = o.load(t.Context(), o.generation(loadOrg), row)
				}
				result <- res
			}()
			// the load holds the lock of the loads, and does not return
			<-entering
			require.False(t, o.mu.TryLock())

			// Close goes on without that lock, and waits for the load
			done := f.closeWaiting()
			require.True(t, o.closed.Load())
			if tc.refresh {
				// the former provider is closed meanwhile
				requireEnded(t, f.clients()[0])
				f.requireOpen(done, 0)
			}
			requireRunning(t, done)
			if tc.late {
				close(f.limit)
				err := <-done
				require.ErrorIs(t, err, ErrCloseTimeout)
				assert.EqualError(t, err, "key provider "+xdb.IDString(1)+" is still being loaded: "+ErrCloseTimeout.Error())
				assert.NotContains(t, fmt.Sprintf("%+v", err), loadSecret)
				assert.Equal(t, err, o.Close(), "a later call does not wait again")
			}
			close(gate)
			if !tc.late {
				require.NoError(t, <-done, "Close waited for the load and closed its provider")
				for _, client := range f.clients() {
					assert.Equal(t, int32(1), client.ended.Load())
				}
			}

			res := <-result
			require.ErrorIs(t, res.err, ErrOrgKeyProvidersClosed)
			assert.Nil(t, res.kp, "the provider is not returned")
			clients := f.clients()
			require.Len(t, clients, map[bool]int{false: 1, true: 2}[tc.refresh])
			requireEnded(t, clients...)
			require.Eventually(t, func() bool {
				return f.unclosed() == 0
			}, waitLimit, waitStep)
			assert.Zero(t, o.loaded.Len(), "the provider is not in memory")
			assert.Empty(t, f.waiting())
			_, err := o.byID(t.Context(), loadOrg, 1)
			assert.ErrorIs(t, err, ErrOrgKeyProvidersClosed)
			for _, client := range clients {
				assert.Equal(t, int32(1), client.closes.Load(), "closed once")
			}
			assert.Zero(t, f.loads(), "the load is not on its way any more")
			assert.Equal(t, int32(1), f.afters.Load(), "one limit for the loads and the providers")
		})
	}
}

// TestOrgKeyProviders_Close_AfterLoad covers a load that signs in while
// Close runs and ends after it: nothing lists its provider then, so it is
// closed at once, and the lookup fails
func TestOrgKeyProviders_Close_AfterLoad(t *testing.T) {
	t.Parallel()
	f := newRetireFixture(t, time.Hour)
	o := f.o
	row := f.row(1, time.Now())
	entering, gate := f.hold()
	result := make(chan error, 1)
	go func() {
		_, err := o.load(t.Context(), o.generation(loadOrg), row)
		result <- err
	}()
	<-entering
	close(f.limit)
	require.ErrorIs(t, o.Close(), ErrCloseTimeout)
	require.Equal(t, 1, f.loads())
	// a load cannot begin any more
	_, err := o.beginLoad(2)
	require.ErrorIs(t, err, ErrOrgKeyProvidersClosed)
	// the load still holds the lock of the loads, and what begins now does
	// not wait for it
	require.False(t, o.mu.TryLock())
	other := f.row(2, time.Now())
	assert.ErrorIs(t, f.returns("a lookup", func() error {
		_, err := o.load(t.Context(), o.generation(loadOrg), other)
		return err
	}), ErrOrgKeyProvidersClosed)
	assert.ErrorIs(t, f.returns("Refresh", func() error {
		return o.Refresh(t.Context(), other)
	}), ErrOrgKeyProvidersClosed)
	assert.NoError(t, f.returns("Forget", func() error {
		o.Forget(loadOrg, 2)
		return nil
	}))
	assert.Empty(t, f.clients())

	close(gate)
	require.ErrorIs(t, <-result, ErrOrgKeyProvidersClosed)
	clients := f.clients()
	require.Len(t, clients, 1)
	requireEnded(t, clients...)
	assert.Zero(t, o.loaded.Len())
	assert.Zero(t, f.loads())
	assert.False(t, o.loaded.Add(1, f.provider(1, new(closedClient))), "a closed memory says that it keeps nothing")
}

// TestOrgKeyProviders_Close_BetweenSteps covers a load that ends when Close
// has closed the memory and not yet raised the generations: the memory
// refuses the provider under the generation that the lookup read, so the
// load retires it, and Close closes it
func TestOrgKeyProviders_Close_BetweenSteps(t *testing.T) {
	t.Parallel()
	f := newRetireFixture(t, time.Hour)
	o := f.o
	row := f.row(1, time.Now())
	entering, gate := f.hold()
	type loaded struct {
		kp  *KeyProvider
		err error
	}
	result := make(chan loaded, 1)
	go func() {
		kp, err := o.load(t.Context(), o.generation(loadOrg), row)
		result <- loaded{kp: kp, err: err}
	}()
	<-entering
	// Close as far as the memory
	gen := o.generation(loadOrg)
	o.closed.Store(true)
	o.loaded.Close()
	close(gate)
	res := <-result
	require.ErrorIs(t, res.err, ErrOrgKeyProvidersClosed)
	assert.Nil(t, res.kp)
	require.Equal(t, gen, o.generation(loadOrg), "the generation of the lookup")
	clients := f.clients()
	require.Len(t, clients, 1)
	waiting := f.waiting()
	require.Len(t, waiting, 1, "the provider that the memory refused waits for Close")
	assert.Nil(t, waiting[0].timer, "no timer after Close began")

	// and the rest of it
	require.NoError(t, o.Close())
	assert.Equal(t, int32(1), clients[0].ended.Load(), "Close closed the provider")
	assert.Equal(t, int32(1), clients[0].closes.Load())
	assert.NotEqual(t, gen, o.generation(loadOrg))
}

// TestOrgKeyProviders_Close_LoadedClient covers a load that ends while Close
// waits for it, with a client that takes its time to close and fails: Close
// closes the client of that load too, waits for it and returns its error
func TestOrgKeyProviders_Close_LoadedClient(t *testing.T) {
	t.Parallel()
	f := newRetireFixture(t, time.Hour)
	o := f.o
	row := f.row(1, time.Now())
	client := new(closedClient).blocking()
	client.err = errors.New(closeFailure)
	f.next = client
	entering, gate := f.hold()
	result := make(chan error, 1)
	go func() {
		_, err := o.load(t.Context(), o.generation(loadOrg), row)
		result <- err
	}()
	<-entering
	done := f.closeWaiting()
	requireRunning(t, done)
	// the load ends in time
	close(gate)
	require.ErrorIs(t, <-result, ErrOrgKeyProvidersClosed)
	<-client.entered
	f.requireOpen(done, 1)
	close(client.release)
	assert.EqualError(t, <-done, rowError(1, closeFailure), "Close waited for the client of the load")
	assert.Equal(t, int32(1), client.ended.Load())
	assert.Equal(t, int32(1), client.closes.Load())
	assert.Equal(t, int32(1), f.afters.Load(), "one limit for the load and its provider")
	assert.Zero(t, f.loads())
}

// TestOrgKeyProviders_Close_LoadFails covers a load that does not sign in.
// Before Close its error is the cause. One that fails after Close began, as
// a sign-in that is cancelled when the process ends, is closed for its
// caller, a lookup or a Refresh: the cause is kept for the log only.
func TestOrgKeyProviders_Close_LoadFails(t *testing.T) {
	t.Parallel()
	started := time.Now().Add(-time.Hour)
	cause := errors.New("the sign-in was cancelled")
	for _, tc := range []struct {
		name string
		// refresh loads by Refresh, over a provider in memory
		refresh bool
		// late ends the load after the limit of Close
		late bool
	}{
		{
			name: "a lookup that fails in time",
		},
		{
			name: "a lookup that fails late",
			late: true,
		},
		{
			name:    "a Refresh that fails in time",
			refresh: true,
		},
		{
			name:    "a Refresh that fails late",
			refresh: true,
			late:    true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newRetireFixture(t, time.Hour)
			o := f.o
			row := f.row(1, started)
			call := func() error {
				_, err := o.load(t.Context(), o.generation(loadOrg), row)
				return err
			}
			// before Close the error of the load is its cause
			f.failNext = cause
			err := call()
			require.ErrorIs(t, err, cause)
			require.NotErrorIs(t, err, ErrOrgKeyProvidersClosed)
			require.Zero(t, f.loads())
			if tc.refresh {
				require.NoError(t, call())
				row = f.row(1, started.Add(time.Second))
				call = func() error {
					return o.Refresh(t.Context(), row)
				}
			}

			f.failNext = cause
			entering, gate := f.hold()
			result := make(chan error, 1)
			go func() {
				result <- call()
			}()
			<-entering
			done := f.closeWaiting()
			if tc.late {
				close(f.limit)
				require.ErrorIs(t, <-done, ErrCloseTimeout)
			}
			close(gate)
			if !tc.late {
				require.NoError(t, <-done)
			}
			err = <-result
			require.ErrorIs(t, err, ErrOrgKeyProvidersClosed)
			assert.NotErrorIs(t, err, cause, "the caller is told that the providers are closed")
			assert.Contains(t, fmt.Sprintf("%+v", err), cause.Error(), "the cause is kept for the log")
			assert.Zero(t, f.loads())
			// the load that failed opened no client; the former provider of
			// a Refresh is closed
			clients := f.clients()
			former := 0
			if tc.refresh {
				former = 1
			}
			require.Len(t, clients, former)
			requireEnded(t, clients...)
		})
	}
}

// TestOrgKeyProviders_Close_LoadHeld covers a load that has put its provider
// in memory and has not ended when Close runs, to its end: Close closes the
// provider with the memory, and waits for the load or names it in its error.
// The load then returns the closed error and no provider, a Refresh the
// closed error: the end of a load and what it returns are one step.
func TestOrgKeyProviders_Close_LoadHeld(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name string
		// refresh loads by Refresh, over a provider in memory
		refresh bool
		// late ends the load after the limit of Close
		late bool
	}{
		{
			name: "a lookup that ends in time",
		},
		{
			name: "a lookup that ends late",
			late: true,
		},
		{
			name:    "a Refresh that ends in time",
			refresh: true,
		},
		{
			name:    "a Refresh that ends late",
			refresh: true,
			late:    true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newRetireFixture(t, time.Hour)
			o := f.o
			call := f.loader(tc.refresh)
			entered, release := f.holdEnd()
			result := f.start(call)
			<-entered
			// the provider is in memory, and the load has not ended
			require.Equal(t, 1, o.loaded.Len())
			require.Equal(t, 1, f.loads())
			clients := f.clients()
			for _, client := range clients {
				require.Zero(t, client.closes.Load())
			}

			// Close closes what is in memory, the provider of the load
			// among it, and waits for the load
			done := f.closeWaiting()
			requireEnded(t, clients...)
			f.requireOpen(done, 0)
			require.Zero(t, o.loaded.Len())
			if tc.late {
				close(f.limit)
				assert.EqualError(t, <-done, "key provider "+xdb.IDString(1)+" is still being loaded: "+ErrCloseTimeout.Error())
			}
			release()
			if !tc.late {
				require.NoError(t, <-done)
			}

			res := <-result
			require.ErrorIs(t, res.err, ErrOrgKeyProvidersClosed)
			assert.Nil(t, res.kp, "a load that Close waited for or named returns no provider")
			assert.Zero(t, o.loaded.Len())
			assert.Zero(t, f.loads())
			assert.Empty(t, f.waiting())
			// the load retired nothing more: a second close would be counted
			assert.Zero(t, f.unclosed())
			require.Len(t, f.clients(), len(clients))
			for _, client := range clients {
				assert.Equal(t, int32(1), client.closes.Load(), "closed once")
				assert.Equal(t, int32(1), client.ended.Load())
			}
		})
	}
}

// TestOrgKeyProviders_Close_LoadBeforeMemory covers a load that ends when
// Close has begun and has not emptied the memory yet: the load returns the
// closed error, and its provider has left the memory and is retired, so
// Close closes it, once
func TestOrgKeyProviders_Close_LoadBeforeMemory(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		refresh bool
	}{
		{
			name: "a lookup",
		},
		{
			name:    "a Refresh",
			refresh: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newRetireFixture(t, time.Hour)
			o := f.o
			call := f.loader(tc.refresh)
			entered, release := f.holdEnd()
			result := f.start(call)
			<-entered
			require.Equal(t, 1, o.loaded.Len())
			// Close as far as its first step
			o.closed.Store(true)
			release()

			res := <-result
			require.ErrorIs(t, res.err, ErrOrgKeyProvidersClosed)
			assert.Nil(t, res.kp)
			assert.Zero(t, o.loaded.Len(), "the provider of the load left the memory")
			assert.Zero(t, f.loads())
			clients := f.clients()
			waiting := f.waiting()
			require.Len(t, waiting, len(clients), "every provider waits for Close")
			last := clients[len(clients)-1]
			for _, r := range waiting {
				// only what was retired before Close began has a timer
				client, _ := r.kp.Provider.(*closedClient)
				assert.Equal(t, client != last, r.timer != nil)
			}

			// and the rest of it
			require.NoError(t, o.Close())
			for _, client := range clients {
				assert.Equal(t, int32(1), client.closes.Load(), "closed once")
				assert.Equal(t, int32(1), client.ended.Load())
			}
			// the count goes down with the done that Close waited for
			assert.Zero(t, f.unclosed())
		})
	}
}

// TestOrgKeyProviders_Close_Owner covers who closes a retired provider whose
// close fails, and who reports the error, in each order of its timer or of
// the load that retires it with the takes of Close: the provider is closed
// once, and its error is returned by Close once and not logged, or, when
// Close never had the provider, logged once. The test is the timer: it runs
// closeRetired where the timer would fire. It is not parallel: the log
// formatter is process-wide.
func TestOrgKeyProviders_Close_Owner(t *testing.T) {
	failure := rowError(1, closeFailure)
	loading := "key provider " + xdb.IDString(1) + " is still being loaded: " + ErrCloseTimeout.Error()
	// lookup returns the load of a row by a lookup
	lookup := func(f *retireFixture, id uint64) func() (*KeyProvider, error) {
		o, ctx, row := f.o, f.t.Context(), f.row(id, time.Now())
		return func() (*KeyProvider, error) {
			return o.load(ctx, o.generation(loadOrg), row)
		}
	}
	// requireClosed requires that the lookup failed since Close began
	requireClosed := func(t *testing.T, result <-chan loadResult) {
		t.Helper()
		res := <-result
		require.ErrorIs(t, res.err, ErrOrgKeyProvidersClosed)
		require.Nil(t, res.kp)
	}
	// requireHanded requires that the providers that were retired since
	// Close began wait for it, with no timer
	requireHanded := func(t *testing.T, f *retireFixture, clients ...*closedClient) {
		t.Helper()
		var handed []*closedClient
		for _, r := range f.waiting() {
			if r.timer == nil {
				handed = append(handed, r.kp.Provider.(*closedClient))
			}
		}
		require.ElementsMatch(t, clients, handed)
	}
	for _, tc := range []struct {
		name string
		// delay is the RetireDelay, an hour without it: a timer that is
		// started by mistake then fires
		delay time.Duration
		// run retires the provider of row 1 over the client, whose close
		// fails, and returns what Close returned
		run func(t *testing.T, f *retireFixture, client *closedClient) error
		// exp is the error of Close, and logged the number of log lines of
		// a provider that did not close
		exp    string
		logged int
	}{
		{
			name: "its timer closed it before Close",
			run: func(_ *testing.T, f *retireFixture, client *closedClient) error {
				f.o.closeRetired(f.retired(1, client))
				return f.o.Close()
			},
			logged: 1,
		},
		{
			name: "its timer fires before the first take",
			run: func(t *testing.T, f *retireFixture, client *closedClient) error {
				r := f.retired(1, client)
				// Close as far as its first step
				f.o.closed.Store(true)
				f.o.closeRetired(r)
				require.Equal(t, []*retiredProvider{r}, f.waiting(), "the provider stays for Close")
				return f.returns("Close", f.o.Close)
			},
			exp: failure,
		},
		{
			name: "its timer is closing it when Close begins",
			run: func(_ *testing.T, f *retireFixture, client *closedClient) error {
				r := f.retired(1, client.blocking())
				fired := make(chan struct{})
				go func() {
					defer close(fired)
					f.o.closeRetired(r)
				}()
				<-client.entered
				done := f.closeWaiting()
				f.requireOpen(done, 1)
				close(client.release)
				err := <-done
				<-fired
				return err
			},
			exp: failure,
		},
		{
			name: "its timer fires between the takes",
			run: func(t *testing.T, f *retireFixture, client *closedClient) error {
				r := f.retired(1, client)
				// Close waits for a load between its takes
				entering, gate := f.hold()
				result := f.start(lookup(f, 2))
				<-entering
				done := f.closeWaiting()
				f.o.closeRetired(r)
				requireRunning(t, done)
				close(gate)
				requireClosed(t, result)
				return <-done
			},
			exp: failure,
		},
		{
			name: "its timer fires after the last take",
			run: func(t *testing.T, f *retireFixture, client *closedClient) error {
				r := f.retired(1, client)
				// Close waits for a provider after its last take
				slow := new(closedClient).blocking()
				f.inMemory(3, slow)
				done := f.close()
				<-slow.entered
				require.Eventually(t, f.drained, waitLimit, waitStep)
				f.o.closeRetired(r)
				requireRunning(t, done)
				close(slow.release)
				return <-done
			},
			exp: failure,
		},
		{
			name: "its timer fires after Close returned",
			run: func(_ *testing.T, f *retireFixture, client *closedClient) error {
				r := f.retired(1, client)
				err := f.o.Close()
				f.o.closeRetired(r)
				return err
			},
			exp: failure,
		},
		{
			name:  "its load ends before the first take",
			delay: time.Millisecond,
			run: func(t *testing.T, f *retireFixture, client *closedClient) error {
				f.next = client
				entered, release := f.holdEnd()
				result := f.start(lookup(f, 1))
				<-entered
				// Close as far as its first step
				f.o.closed.Store(true)
				release()
				requireClosed(t, result)
				requireHanded(t, f, client)
				return f.returns("Close", f.o.Close)
			},
			exp: failure,
		},
		{
			name:  "its load ends between the takes",
			delay: time.Millisecond,
			run: func(t *testing.T, f *retireFixture, client *closedClient) error {
				f.next = client
				entering, gate := f.hold()
				entered, release := f.holdEnd()
				result := f.start(lookup(f, 1))
				<-entering
				done := f.closeWaiting()
				close(gate)
				// the load has retired its provider, and has not ended
				<-entered
				requireHanded(t, f, client)
				// it closes at once, and stays for the last take
				requireEnded(t, client)
				f.requireOpen(done, 0)
				requireHanded(t, f, client)
				release()
				requireClosed(t, result)
				return <-done
			},
			exp: failure,
		},
		{
			name:  "its load ends after the last take",
			delay: time.Millisecond,
			run: func(t *testing.T, f *retireFixture, client *closedClient) error {
				f.next = client
				entering, gate := f.hold()
				result := f.start(lookup(f, 1))
				<-entering
				done := f.closeWaiting()
				close(f.limit)
				err := <-done
				require.True(t, f.drained())
				// the load that Close left behind closes its provider
				close(gate)
				requireClosed(t, result)
				return err
			},
			exp:    loading,
			logged: 1,
		},
		{
			name: "its timer fires and the load of another ends between the takes",
			run: func(t *testing.T, f *retireFixture, client *closedClient) error {
				// the timer of this one is the long one of the fixture, and
				// the test fires it; only what is retired after it would get
				// a short one, before any other goroutine runs
				r := f.retired(1, client)
				f.o.cfg.RetireDelay = time.Millisecond
				other := new(closedClient)
				other.err = errors.New(closeFailure)
				f.next = other
				entering, gate := f.hold()
				entered, release := f.holdEnd()
				result := f.start(lookup(f, 2))
				<-entering
				done := f.closeWaiting()
				close(gate)
				<-entered
				requireHanded(t, f, other)
				f.o.closeRetired(r)
				requireEnded(t, other)
				release()
				requireClosed(t, result)
				err := <-done
				assert.Equal(t, int32(1), other.closes.Load())
				return err
			},
			// the first take, then the last
			exp: failure + "\n" + rowError(2, closeFailure),
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capture := new(logBuffer)
			prev := xlog.GetFormatter()
			xlog.SetFormatter(xlog.NewStringFormatter(capture))
			t.Cleanup(func() { xlog.SetFormatter(prev) })
			lines := func() int {
				return strings.Count(capture.String(), "reason=close_key_provider")
			}
			f := newRetireFixture(t, cmp.Or(tc.delay, time.Hour))
			client := new(closedClient)
			client.err = errors.New(closeFailure)

			err := tc.run(t, f, client)
			if tc.exp == "" {
				assert.NoError(t, err)
			} else {
				assert.EqualError(t, err, tc.exp)
			}
			assert.Equal(t, err, f.o.Close(), "a later call returns the same")
			// the provider of a load that was left behind closes on a
			// goroutine of its own, which logs
			requireEnded(t, client)
			require.Eventually(t, func() bool {
				return f.unclosed() == 0 && lines() == tc.logged
			}, waitLimit, waitStep, "%s", capture)
			assert.Equal(t, int32(1), client.closes.Load(), "closed once")
			assert.Empty(t, f.waiting())
			if tc.logged > 0 {
				assert.Contains(t, capture.String(), "reason=close_key_provider key_provider_id="+xdb.IDString(1)+" err=")
				assert.Contains(t, capture.String(), closeFailure)
			}
		})
	}
}

// heldLog is the log output of a test that holds the line with a text:
// entered is closed when the line is written, which then waits for free
type heldLog struct {
	text    string
	entered chan struct{}
	release chan struct{}
	hold    sync.Once
	let     sync.Once
}

func (w *heldLog) Write(p []byte) (int, error) {
	if strings.Contains(string(p), w.text) {
		w.hold.Do(func() {
			close(w.entered)
			<-w.release
		})
	}
	return len(p), nil
}

// free lets the line go on
func (w *heldLog) free() {
	w.let.Do(func() { close(w.release) })
}

// logLevel returns the level of the logger of the package
func logLevel() xlog.LogLevel {
	for level := xlog.TRACE; level > xlog.CRITICAL; level-- {
		if logger.LevelAt(level) {
			return level
		}
	}
	return xlog.CRITICAL
}

// TestOrgKeyProviders_Close_LoadInLog covers the opposite order: a load that
// has ended, with its provider in memory, and is held in the log line of its
// success when Close runs. Close does not wait for it and does not name it,
// and closes the provider as it closes one that a caller holds; the lookup
// returns that provider, and the Refresh no error. It is not parallel: the
// log formatter and the level of the package are process-wide.
func TestOrgKeyProviders_Close_LoadInLog(t *testing.T) {
	for _, tc := range []struct {
		name    string
		refresh bool
		// status is the line of the load
		status string
	}{
		{
			name:   "a lookup",
			status: "status=key_provider_loaded",
		},
		{
			name:    "a Refresh",
			refresh: true,
			status:  "status=key_provider_replaced",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			f := newRetireFixture(t, time.Hour)
			o := f.o
			call := f.loader(tc.refresh)
			held := &heldLog{
				text:    tc.status,
				entered: make(chan struct{}),
				release: make(chan struct{}),
			}
			prev, level := xlog.GetFormatter(), logLevel()
			xlog.SetFormatter(xlog.NewStringFormatter(held))
			xlog.SetPackageLogLevel(logRepo, logPackage, xlog.DEBUG)
			t.Cleanup(func() {
				xlog.SetPackageLogLevel(logRepo, logPackage, level)
				xlog.SetFormatter(prev)
			})
			// a held line holds every log of the process
			t.Cleanup(held.free)

			result := f.start(call)
			select {
			case <-held.entered:
			case <-time.After(waitLimit):
				require.Fail(t, "the load does not log its success")
			}
			// the load has ended, and its provider is in memory
			require.Zero(t, f.loads())
			require.Equal(t, 1, o.loaded.Len())
			clients := f.clients()

			// Close does not wait for the load: it needs no limit
			require.NoError(t, f.returns("Close", o.Close))
			for _, client := range clients {
				assert.Equal(t, int32(1), client.closes.Load(), "closed once")
				assert.Equal(t, int32(1), client.ended.Load())
			}
			assert.Zero(t, o.loaded.Len())

			held.free()
			res := <-result
			require.NoError(t, res.err, "the load ended before Close began")
			if !tc.refresh {
				require.NotNil(t, res.kp)
				assert.True(t, res.kp.Retired(), "what holds the provider builds again")
			}
			assert.Zero(t, f.unclosed())
			for _, client := range clients {
				assert.Equal(t, int32(1), client.closes.Load())
			}
		})
	}
}

// TestOrgKeyProviders_LoadPanics covers a Load of the configuration that
// panics: the load ends all the same, and the lock of the loads is free, so
// neither a later load nor Close waits for it
func TestOrgKeyProviders_LoadPanics(t *testing.T) {
	t.Parallel()
	for _, tc := range []struct {
		name    string
		refresh bool
	}{
		{
			name: "a lookup",
		},
		{
			name:    "a Refresh",
			refresh: true,
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			t.Parallel()
			f := newRetireFixture(t, time.Hour)
			o := f.o
			call := f.loader(tc.refresh)
			f.panicNext = closePanic
			require.PanicsWithValue(t, closePanic, func() {
				_, _ = call()
			})
			require.Zero(t, f.loads(), "the load has ended")
			require.True(t, o.mu.TryLock())
			o.mu.Unlock()
			// the next load of the row works
			kp, err := o.load(t.Context(), o.generation(loadOrg), f.row(1, time.Now()))
			require.NoError(t, err)
			require.NotNil(t, kp)
			require.NoError(t, f.returns("Close", o.Close))
			requireEnded(t, f.clients()...)
		})
	}
}

// logBuffer is the log output of a test, written by every goroutine
type logBuffer struct {
	mu  sync.Mutex
	buf bytes.Buffer
}

func (b *logBuffer) Write(p []byte) (int, error) {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.Write(p)
}

func (b *logBuffer) String() string {
	b.mu.Lock()
	defer b.mu.Unlock()
	return b.buf.String()
}

// secretPanic is the value of a panic that holds a secret
type secretPanic struct {
	pin string
}

// TestCloseCrypto_PanicValue covers a client that panics in its Close with a
// value that holds a secret, as the configuration it was given: the error
// says that it panicked and with a value of which type, and neither the
// error, in the form the closers log, nor a log line of this package has
// the value. It is not parallel: the log formatter is process-wide.
func TestCloseCrypto_PanicValue(t *testing.T) {
	for _, tc := range []struct {
		name  string
		value any
		kind  string
	}{
		{
			name:  "a string",
			value: "pin=" + loadSecret,
			kind:  "string",
		},
		{
			name:  "a struct",
			value: secretPanic{pin: loadSecret},
			kind:  "ca.secretPanic",
		},
		{
			name:  "an error",
			value: errors.Newf("unable to log in with %s", loadSecret),
			kind:  "*withstack.withStack",
		},
		{
			name:  "of the runtime",
			value: runtimePanic(t),
			kind:  "runtime.boundsError",
		},
	} {
		t.Run(tc.name, func(t *testing.T) {
			capture := new(logBuffer)
			prev := xlog.GetFormatter()
			xlog.SetFormatter(xlog.NewStringFormatter(capture))
			t.Cleanup(func() { xlog.SetFormatter(prev) })
			text := panicText + tc.kind

			var err error
			require.NotPanics(t, func() {
				err = CloseCrypto(&closedClient{panics: tc.value})
			})
			assert.EqualError(t, err, text)
			// the form in which App.Close logs the error of a closer
			verbose := fmt.Sprintf("%+v", err)
			assert.NotContains(t, verbose, loadSecret)
			assert.NotContains(t, verbose, "stack trace", "no stack of the panic")

			// the timers of the fixture do not fire: the test is the timer
			f := newRetireFixture(t, time.Hour)
			// a client that this package opened for one call with a row; it
			// is closed whatever it says of itself
			once := &closedClient{
				panics:   tc.value,
				nameless: true,
			}
			require.NotPanics(t, func() {
				closeProvider(f.row(3, time.Now()), once)
			})
			assert.Equal(t, int32(1), once.closes.Load())
			// a retired provider whose time has come
			timed := f.retired(1, &closedClient{panics: tc.value})
			require.NotPanics(t, func() {
				f.o.closeRetired(timed)
			})
			require.Empty(t, f.waiting(), "the provider is closed, and Close does not find it")
			// and one in memory, which Close closes
			f.inMemory(2, &closedClient{panics: tc.value})
			err = f.o.Close()
			assert.EqualError(t, err, rowError(2, text))
			assert.NotContains(t, fmt.Sprintf("%+v", err), loadSecret)

			logged := capture.String()
			assert.NotContains(t, logged, loadSecret)
			assert.Equal(t, 2, strings.Count(logged, "reason=close_key_provider"), logged)
			assert.Equal(t, 2, strings.Count(logged, text), logged)
			assert.Contains(t, logged, "func=closeProvider reason=close_key_provider key_provider_id="+xdb.IDString(3))
			assert.Contains(t, logged, "func=logClose reason=close_key_provider key_provider_id="+xdb.IDString(1))
			assert.NotContains(t, logged, "model=")
		})
	}
}

// runtimePanic returns the value of a panic of the Go runtime
func runtimePanic(t *testing.T) (value any) {
	t.Helper()
	defer func() {
		value = recover()
	}()
	var list []int
	index := len(list) + 1
	_ = list[index]
	return nil
}
