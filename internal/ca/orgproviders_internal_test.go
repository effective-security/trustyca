package ca

import (
	"bytes"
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
		return f.limit
	}
	// every test closes the providers itself, with what it expects of it
	t.Cleanup(func() { _ = o.Close() })
	return f
}

// open is the Load of the configuration: it returns a client, after the
// test lets it when the load is held (hold)
func (f *retireFixture) open(cryptoprov.TokenConfig, *cryptoprov.Credentials) (cryptoprov.Provider, error) {
	f.mu.Lock()
	gate, entering := f.gate, f.entering
	f.gate, f.entering = nil, nil
	f.mu.Unlock()
	if gate != nil {
		close(entering)
		<-gate
	}
	client := new(closedClient)
	f.mu.Lock()
	defer f.mu.Unlock()
	f.opened = append(f.opened, client)
	return client, nil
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
		closeProvider(late.Provider)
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

			done := f.close()
			// Close goes on without that lock, and waits for the load
			require.Eventually(t, o.closed.Load, waitLimit, waitStep)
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
				return o.unclosed.Load() == 0
			}, waitLimit, waitStep)
			assert.Zero(t, o.loaded.Len(), "the provider is not in memory")
			assert.Empty(t, f.waiting())
			_, err := o.byID(t.Context(), loadOrg, 1)
			assert.ErrorIs(t, err, ErrOrgKeyProvidersClosed)
			for _, client := range clients {
				assert.Equal(t, int32(1), client.closes.Load(), "closed once")
			}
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
	// a load cannot begin any more
	_, err := o.beginLoad(2)
	require.ErrorIs(t, err, ErrOrgKeyProvidersClosed)
	assert.ErrorIs(t, o.Refresh(t.Context(), f.row(2, time.Now())), ErrOrgKeyProvidersClosed)
	assert.Empty(t, f.clients())

	close(gate)
	require.ErrorIs(t, <-result, ErrOrgKeyProvidersClosed)
	clients := f.clients()
	require.Len(t, clients, 1)
	requireEnded(t, clients...)
	assert.Zero(t, o.loaded.Len())
	assert.False(t, o.loaded.Add(1, f.provider(1, new(closedClient))), "a closed memory says that it keeps nothing")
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

			// a client that this package opened for one call
			require.NotPanics(t, func() {
				closeProvider(&closedClient{panics: tc.value})
			})
			// a retired provider that its timer closes, and one in memory
			f := newRetireFixture(t, time.Millisecond)
			f.retired(1, &closedClient{panics: tc.value})
			require.Eventually(t, func() bool {
				return strings.Contains(capture.String(), "key_provider_id=")
			}, waitLimit, waitStep)
			f.inMemory(2, &closedClient{panics: tc.value})
			err = f.o.Close()
			assert.EqualError(t, err, rowError(2, text))
			assert.NotContains(t, fmt.Sprintf("%+v", err), loadSecret)

			logged := capture.String()
			assert.NotContains(t, logged, loadSecret)
			assert.Equal(t, 2, strings.Count(logged, "reason=close_key_provider"), logged)
			assert.Equal(t, 2, strings.Count(logged, text), logged)
			assert.Contains(t, logged, "model=kp-test")
			assert.Contains(t, logged, "key_provider_id="+xdb.IDString(1))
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
