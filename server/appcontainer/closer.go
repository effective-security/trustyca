package appcontainer

import (
	"io"
	"reflect"
	"slices"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/cryptoprov"
)

// The settings whose crypto providers the container loads, and closes: the
// names are in the errors of a provider that does not close
const (
	settingCrypto       = "crypto_provider"
	settingKeyProviders = "ca.key_providers"
)

// reasonCloseUnused is the reason of the log of a crypto provider that was
// loaded by a constructor that failed, and does not close
const reasonCloseUnused = "close_unused_provider"

const (
	// closeProviderMsg is the error of a crypto provider that did not close,
	// with its setting and its name: the manufacturer and the model
	closeProviderMsg = "%s: unable to close %s"
	// unnamedProvider is the name of a crypto provider that panics when it
	// is asked for its manufacturer or its model
	unnamedProvider = "a provider without a name"
)

// Closer provides a closer interface
type Closer struct {
	closers []io.Closer
	closed  bool
	lock    sync.RWMutex
}

// NewCloser returns new instance of a closer
func NewCloser(capacity int) *Closer {
	return &Closer{
		closers: make([]io.Closer, 0, capacity),
	}
}

// OnClose adds a closer to be called when application exists
func (a *Closer) OnClose(closer io.Closer) {
	if closer == nil {
		return
	}

	a.lock.Lock()
	defer a.lock.Unlock()

	a.closers = append(a.closers, closer)
}

// Close implements Closer interface to clean up resources
func (a *Closer) Close() error {
	a.lock.Lock()
	defer a.lock.Unlock()

	if a.closed {
		return errors.New("already closed")
	}

	var lastErr error
	a.closed = true
	// close in reverse order
	for i := len(a.closers) - 1; i >= 0; i-- {
		closer := a.closers[i]
		if closer != nil {
			err := closer.Close()
			if err != nil {
				lastErr = err
				logger.KV(xlog.ERROR, "err", err.Error())
			}
		}
	}

	return lastErr
}

// cryptoProviders closes the crypto providers of one setting, which the
// container loaded: what loads a provider closes it. Each provider is closed
// once, also when the list has it twice or Close is called again, and a
// provider that fails to close, whose Close panics or does not return does not
// keep the others open. A provider without a Close, as the software one, has
// nothing to close.
type cryptoProviders struct {
	// setting is the setting of the configuration that named the providers
	setting string
	// closing has the providers that Close closes: each instance with a
	// Close once, the last of the setting first
	closing []*closingProvider
	// limit is how long Close waits for the providers
	limit time.Duration
	// after returns the channel that ends that wait: time.After, or the one
	// of a test
	after func(d time.Duration) <-chan time.Time
	// open is the number of the providers that Close is closing and whose
	// Close has not ended: once Close has returned, those it left behind. It
	// changes with the done of a provider, under mu, so whoever reads it
	// under mu sees no provider counted whose done is closed, and none
	// missing whose done is open. The tests read it.
	mu   sync.Mutex
	open int
	once sync.Once
	err  error
}

// closingProvider is a crypto provider that Close closes
type closingProvider struct {
	prov cryptoprov.Provider
	// name is the manufacturer and the model of the provider, for the error
	// of its close. It is read when the closer is made: nothing is asked of
	// a provider that is closing or closed, which may answer after its
	// Close only, or not at all.
	name string
	// done is closed when the Close of the provider has ended, with its
	// error in err; both change under the mu of the closer, with its count
	done chan struct{}
	err  error
}

// newCryptoProviders returns the closer of the providers of a setting, which
// waits for them for the limit; zero or less is the default of the ca
// package (ca.DefaultCloseTimeout). It reads the names of the providers.
func newCryptoProviders(setting string, providers []cryptoprov.Provider, limit time.Duration) *cryptoProviders {
	if limit <= 0 {
		limit = ca.DefaultCloseTimeout
	}
	c := &cryptoProviders{
		setting: setting,
		limit:   limit,
		after:   time.After,
	}
	for i := len(providers) - 1; i >= 0; i-- {
		prov := providers[i]
		_, ok := prov.(io.Closer)
		if !ok || slices.ContainsFunc(c.closing, func(other *closingProvider) bool {
			return sameProvider(other.prov, prov)
		}) {
			continue
		}
		c.closing = append(c.closing, &closingProvider{
			prov: prov,
			name: providerName(prov),
			done: make(chan struct{}),
		})
	}
	return c
}

// providerName returns the manufacturer and the model of a crypto provider;
// one that panics when it is asked has the name of unnamedProvider
func providerName(prov cryptoprov.Provider) (name string) {
	defer func() {
		if recover() != nil {
			name = unnamedProvider
		}
	}()
	return prov.Manufacturer() + "/" + prov.Model()
}

// keyProvidersCloser returns the closer of the crypto providers of the key
// providers of the authorities (ca.key_providers), with the limit of its
// wait
func keyProvidersCloser(providers []*ca.KeyProvider, limit time.Duration) *cryptoProviders {
	list := make([]cryptoprov.Provider, 0, len(providers))
	for _, kp := range providers {
		list = append(list, kp.Provider)
	}
	return newCryptoProviders(settingKeyProviders, list, limit)
}

// Close closes the providers and returns the errors of those that did not
// close: each has the setting, the manufacturer and the model of its
// provider, and nothing of its configuration. A provider whose Close panics
// has the Go type of the value of the panic in its error and never the
// value, which can hold a PIN (ca.CloseCrypto). A later call closes nothing
// and returns the same error.
//
// A provider of xpki waits in its Close for its operations in flight, and one
// of them may get no answer. So the providers are closed beside each other,
// and Close waits for all of them for the limit at most: the closers after
// this one, the DB among them, run, and the process ends. A provider that has
// not closed by then is left behind, still closing on a goroutine of its own,
// and is an error (ca.ErrCloseTimeout). Close asks a provider for nothing but
// its Close, so one that does not answer while it closes does not hold it
// either.
func (c *cryptoProviders) Close() error {
	c.once.Do(func() {
		c.mu.Lock()
		c.open = len(c.closing)
		c.mu.Unlock()
		for _, one := range c.closing {
			go func() {
				// the provider is closed under no lock
				err := ca.CloseCrypto(one.prov)
				c.mu.Lock()
				defer c.mu.Unlock()
				one.err = err
				c.open--
				close(one.done)
			}()
		}
		timeout := c.after(c.limit)
		expired := false
		for _, one := range c.closing {
			if !expired {
				select {
				case <-one.done:
				case <-timeout:
					expired = true
				}
			}
			// after the limit: what has closed meanwhile, without a wait
			err := error(ca.ErrCloseTimeout)
			select {
			case <-one.done:
				err = one.err
			default:
			}
			if err != nil {
				c.err = errors.Join(c.err, errors.WithMessagef(err, closeProviderMsg, c.setting, one.name))
			}
		}
	})
	return c.err
}

// sameProvider reports whether the two are one instance of a provider.
// Providers of two types, or of a type whose values cannot be compared, also
// by what an interface field of them holds, are never the same: comparing
// them would panic.
func sameProvider(a, b cryptoprov.Provider) bool {
	va, vb := reflect.ValueOf(a), reflect.ValueOf(b)
	if va.Type() != vb.Type() || !va.Comparable() || !vb.Comparable() {
		return false
	}
	return va.Equal(vb)
}

// closeUnused closes the providers that a constructor loaded before it
// failed: nothing was registered with the closer for them. The constructor
// returns its own error, so the one of a provider that does not close is
// only logged.
func closeUnused(providers *cryptoProviders) {
	err := providers.Close()
	if err != nil {
		logger.KV(xlog.WARNING,
			"reason", reasonCloseUnused,
			"err", err.Error())
	}
}
