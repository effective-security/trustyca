package appcontainer

import (
	"io"
	"reflect"
	"sync"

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
// provider that fails to close does not keep the others open. A provider
// without a Close, as the software one, has nothing to close.
type cryptoProviders struct {
	// setting is the setting of the configuration that named the providers
	setting   string
	providers []cryptoprov.Provider
	once      sync.Once
	err       error
}

// newCryptoProviders returns the closer of the providers of a setting
func newCryptoProviders(setting string, providers []cryptoprov.Provider) *cryptoProviders {
	return &cryptoProviders{
		setting:   setting,
		providers: providers,
	}
}

// keyProvidersCloser returns the closer of the crypto providers of the key
// providers of the authorities (ca.key_providers)
func keyProvidersCloser(providers []*ca.KeyProvider) *cryptoProviders {
	list := make([]cryptoprov.Provider, 0, len(providers))
	for _, kp := range providers {
		list = append(list, kp.Provider)
	}
	return newCryptoProviders(settingKeyProviders, list)
}

// Close closes the providers, in the reverse order of the list, and returns
// the errors of those that did not close: each has the setting, the
// manufacturer and the model of its provider, and nothing of its
// configuration. A later call closes nothing and returns the same error.
func (c *cryptoProviders) Close() error {
	c.once.Do(func() {
		var closed []cryptoprov.Provider
		for i := len(c.providers) - 1; i >= 0; i-- {
			prov := c.providers[i]
			closer, ok := prov.(io.Closer)
			if !ok || sameProvider(closed, prov) {
				continue
			}
			closed = append(closed, prov)
			err := closer.Close()
			if err != nil {
				c.err = errors.Join(c.err, errors.WithMessagef(err, "%s: unable to close %s/%s",
					c.setting, prov.Manufacturer(), prov.Model()))
			}
		}
	})
	return c.err
}

// sameProvider reports whether the list has the instance of the provider. A
// provider of a type that cannot be compared is never the same as another.
func sameProvider(list []cryptoprov.Provider, prov cryptoprov.Provider) bool {
	if !reflect.TypeOf(prov).Comparable() {
		return false
	}
	for _, other := range list {
		if reflect.TypeOf(other).Comparable() && other == prov {
			return true
		}
	}
	return false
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
