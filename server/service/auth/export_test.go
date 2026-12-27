package auth

import (
	"bytes"
	"compress/gzip"
	"context"
	stderrors "errors"
	"fmt"
	"io"
	"net"
	"net/http"
	"slices"
	"strings"
	"sync/atomic"
	"testing"
	"time"
	"unsafe"

	"github.com/effective-security/porto/gserver"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/porto/pkg/discovery"
	"github.com/effective-security/porto/xhttp/header"
	"github.com/effective-security/porto/xhttp/httperror"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/xpki/v2/jwt/dpop"
	"github.com/effective-security/xpki/v2/jwt/oauth2client"
	"github.com/stretchr/testify/require"
)

// WithCache returns a copy of the service that keeps its one-time codes in
// the given cache: the tests of a deployment without Redis
func (s *Service) WithCache(c cache.Provider) *Service {
	svc := *s
	svc.cache = c
	return &svc
}

// WithMXLookup returns a copy of the service that resolves the mail
// exchangers of a login by email with the given lookup. The copy shares the
// remembered providers of the addresses: use an address of its own for each
// case.
func (s *Service) WithMXLookup(lookup func(ctx context.Context, domain string) ([]*net.MX, error)) *Service {
	svc := *s
	svc.lookupMX = lookup
	return &svc
}

// SetMXLookup replaces the lookup of the mail exchangers of the service
// itself, so that no test asks the DNS
func (s *Service) SetMXLookup(lookup func(ctx context.Context, domain string) ([]*net.MX, error)) {
	s.lookupMX = lookup
}

// WithDPoPReplay returns a copy of the service that records the proofs of the
// logins in the given store, at most limit of them at a time
func (s *Service) WithDPoPReplay(store dpop.ReplayStore, limit int) (*Service, error) {
	replay, err := newLoginReplay(store, limit)
	if err != nil {
		return nil, err
	}
	svc := *s
	svc.dpopReplay = replay
	return &svc, nil
}

// WithOAuthProvider returns a copy of the service with the given OAuth2
// clients in place of those of the configuration
func (s *Service) WithOAuthProvider(p *oauth2client.Provider) *Service {
	svc := *s
	svc.oauthProvider = p
	return &svc
}

// MaxIdpAnswer is the longest body of an answer of an identity provider that
// the callback reads
const MaxIdpAnswer = maxIdpAnswer

// ErrorTexts returns every text of an error: its own and the verbose one, of
// the error, of what it wraps and of the cause of an answer. The tests look
// in it for what no error may have.
func ErrorTexts(err error) string {
	var b strings.Builder
	for range 16 {
		if err == nil {
			break
		}
		fmt.Fprintf(&b, "%s\n%v\n%+v\n", err.Error(), err, err)
		var he *httperror.Error
		if stderrors.As(err, &he) && he.Cause() != nil {
			cause := he.Cause()
			fmt.Fprintf(&b, "%s\n%+v\n", cause.Error(), cause)
		}
		err = stderrors.Unwrap(err)
	}
	return b.String()
}

// PaddedJSON returns start, a run of one letter and end, size bytes long: a
// JSON text of that size when start ends in a string and end closes it
func PaddedJSON(start, end string, size int) string {
	return start + strings.Repeat("x", size-len(start)-len(end)) + end
}

// WrongChecksumGzip returns the body in the gzip coding with a checksum that
// is not the one of the body: who reads it gets every byte of the body, and
// the error of the checksum together with the last ones
func WrongChecksumGzip(tb testing.TB, body string) []byte {
	tb.Helper()
	var coded bytes.Buffer
	zw := gzip.NewWriter(&coded)
	_, err := io.WriteString(zw, body)
	require.NoError(tb, err)
	require.NoError(tb, zw.Close())
	res := coded.Bytes()
	// the coding ends with the checksum and the size, four bytes each
	res[len(res)-8] ^= 0xff
	return res
}

// GzipAnswer returns a handler of an identity provider of a test that answers
// the status and the content type with a body that is in the gzip coding
// already
func GzipAnswer(code int, contentType string, coded []byte) http.HandlerFunc {
	return func(w http.ResponseWriter, r *http.Request) {
		_ = r.ParseForm()
		w.Header().Set(header.ContentType, contentType)
		w.Header().Set(header.ContentEncoding, "gzip")
		w.WriteHeader(code)
		_, _ = w.Write(coded)
	}
}

// EndlessBody is a handler of an identity provider of a test that answers
// HTTP 200 with Start and then a body that does not end: it stops when the
// client is gone, and after Limit bytes at the latest. With a Pause it sends a
// byte at a time and waits in between. Came, when it is there, gets a value
// once the head of an answer is sent.
type EndlessBody struct {
	Start string
	Pause time.Duration
	Limit int
	Came  chan<- struct{}

	sent   atomic.Int64
	active atomic.Int32
}

// Sent returns the number of bytes of the bodies that the handler wrote, and
// whether it is still writing one
func (e *EndlessBody) Sent() (int64, bool) {
	return e.sent.Load(), e.active.Load() > 0
}

// ServeHTTP writes the answer
func (e *EndlessBody) ServeHTTP(w http.ResponseWriter, r *http.Request) {
	e.active.Add(1)
	defer e.active.Add(-1)
	w.Header().Set(header.ContentType, header.ApplicationJSON)
	_, _ = io.WriteString(w, e.Start)
	rc := http.NewResponseController(w)
	_ = rc.Flush()
	if e.Came != nil {
		select {
		case e.Came <- struct{}{}:
		default:
		}
	}
	chunk := []byte(strings.Repeat("x", 32<<10))
	if e.Pause > 0 {
		chunk = chunk[:1]
	}
	for sent := 0; sent < e.Limit; sent += len(chunk) {
		if _, err := w.Write(chunk); err != nil {
			return
		}
		e.sent.Add(int64(len(chunk)))
		if e.Pause == 0 {
			continue
		}
		_ = rc.Flush()
		select {
		case <-r.Context().Done():
			return
		case <-time.After(e.Pause):
		}
	}
}

// WithIdpTimeout returns a copy of the service that ends a call to an
// identity provider after the given time, in place of idpAPITimeout
func (s *Service) WithIdpTimeout(limit time.Duration) *Service {
	svc := *s
	svc.idpTimeout = limit
	return &svc
}

// RefusalTTL is how long the service remembers that an address is not
// admitted to the login by email
const RefusalTTL = refusalTTL

// WithDb returns a copy of the service over the given DB. The copy shares
// the remembered providers and refusals of the logins by email: use an
// address of its own for each case.
func (s *Service) WithDb(d db.OrgsDb) *Service {
	svc := *s
	svc.db = d
	return &svc
}

// SetDb replaces the DB of the service itself, so that the tests know the
// events it records
func (s *Service) SetDb(d db.OrgsDb) {
	s.db = d
}

// WithEmailMemory returns a copy of the service that remembers the
// providers and the refusals of the logins by email on its own, as another
// instance does, and takes the time from now
func (s *Service) WithEmailMemory(now func() time.Time) (*Service, error) {
	refused, err := newEmailRefusals(maxRefusals, refusalTTL, now)
	if err != nil {
		return nil, err
	}
	providers, err := newEmailProviders(maxEmailProviders, emailProviderTTL, now)
	if err != nil {
		return nil, err
	}
	svc := *s
	svc.emailProviders = providers
	svc.refusedEmails = refused
	return &svc, nil
}

// EmailMemory returns the addresses the service remembers of the logins by
// email, as it keeps them: those whose provider it keeps and the refused
// ones, ended or not
func (s *Service) EmailMemory() []string {
	p, r := s.emailProviders, s.refusedEmails
	p.mu.Lock()
	defer p.mu.Unlock()
	r.mu.Lock()
	defer r.mu.Unlock()
	return slices.Concat(p.entries.Keys(), r.until.Keys())
}

// PartOf reports whether the bytes of sub are bytes of s and not a copy of
// them: kept, sub keeps the whole of s in memory
func PartOf(sub, s string) bool {
	if sub == "" || s == "" {
		return false
	}
	at := uintptr(unsafe.Pointer(unsafe.StringData(sub)))
	start := uintptr(unsafe.Pointer(unsafe.StringData(s)))
	return at >= start && at < start+uintptr(len(s))
}

// ReasonRequestEnded is the log reason of a login by email whose request
// ended before the DB answered
const ReasonRequestEnded = reasonRequestEnded

// discoveryServer is the server of a service with another discovery
type discoveryServer struct {
	gserver.GServer
	disco discovery.Discovery
}

func (d *discoveryServer) Discovery() discovery.Discovery {
	return d.disco
}

// WithDiscovery returns a copy of the service on a server with the given
// discovery: the services of the other listeners of its process
func (s *Service) WithDiscovery(d discovery.Discovery) *Service {
	svc := *s
	svc.server = &discoveryServer{
		GServer: s.server,
		disco:   d,
	}
	return &svc
}
