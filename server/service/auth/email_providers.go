package auth

import (
	"strings"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"github.com/hashicorp/golang-lru/v2/simplelru"
)

const (
	// maxEmailProviders is the number of addresses whose provider an
	// instance remembers: the one asked for least recently goes first
	maxEmailProviders = 100
	// emailProviderTTL is how long an instance remembers the provider it
	// selected for an address: the longest a change of the mail exchangers
	// of a domain takes to select another provider. It bounds nothing about
	// who is admitted, which is asked for every login.
	emailProviderTTL = 5 * time.Minute
)

// emailProviders remembers the provider selected for an address of a login by
// email, each for a limited time from its selection, so that the DNS is not
// asked for every login. It is the memory of one instance and is safe for
// concurrent use.
//
// Nothing runs on its own for it, no goroutine and no timer, so there is
// nothing to stop when the service is closed. An entry whose time is over is
// absent: every call of lookup and add drops all of them first, and looks
// through the entries for it only once the time of the first of them is over.
type emailProviders struct {
	mu      sync.Mutex
	ttl     time.Duration
	now     func() time.Time
	entries *simplelru.LRU[string, emailProvider]
	// nextEnd is no later than the time the first entry ends, and zero when
	// there is no entry: before it no entry has ended
	nextEnd time.Time
}

// emailProvider is the provider selected for an address
type emailProvider struct {
	client *oauth2client.Client
	// until is the time the selection ends
	until time.Time
}

// newEmailProviders returns a memory of the providers of at most size
// addresses, each kept for ttl of the clock now
func newEmailProviders(size int, ttl time.Duration, now func() time.Time) (*emailProviders, error) {
	entries, err := simplelru.NewLRU[string, emailProvider](size, nil)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to create the memory of login providers")
	}
	return &emailProviders{
		ttl:     ttl,
		now:     now,
		entries: entries,
	}, nil
}

// lookup returns the provider remembered for the address, and false when
// there is none or its time is over. It does not extend that time.
func (p *emailProviders) lookup(email string) (*oauth2client.Client, bool) {
	p.mu.Lock()
	defer p.mu.Unlock()
	p.dropEnded(p.now())
	entry, found := p.entries.Get(email)
	return entry.client, found
}

// add remembers the provider of the address for the ttl, in place of the one
// it had.
//
// It keeps a copy of the address, which can be a part of a much longer text
// of the request: kept as it is, it would keep that text in memory.
func (p *emailProviders) add(email string, client *oauth2client.Client) {
	p.mu.Lock()
	defer p.mu.Unlock()
	now := p.now()
	p.dropEnded(now)
	until := now.Add(p.ttl)
	p.entries.Add(strings.Clone(email), emailProvider{
		client: client,
		until:  until,
	})
	if p.nextEnd.IsZero() || until.Before(p.nextEnd) {
		p.nextEnd = until
	}
}

// dropEnded removes the entries whose time is over, and does nothing before
// the first of them can have ended. The caller holds the lock.
func (p *emailProviders) dropEnded(now time.Time) {
	if p.nextEnd.IsZero() || now.Before(p.nextEnd) {
		return
	}
	var next time.Time
	for _, email := range p.entries.Keys() {
		entry, found := p.entries.Peek(email)
		if !found {
			continue
		}
		if !now.Before(entry.until) {
			p.entries.Remove(email)
			continue
		}
		if next.IsZero() || entry.until.Before(next) {
			next = entry.until
		}
	}
	p.nextEnd = next
}
