package shared

import (
	"context"
	"io"
	"strconv"
	"sync"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/porto/pkg/discovery"
	"github.com/effective-security/trustyca/api/client"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xlog"
	"golang.org/x/sync/singleflight"
)

// BackendLocator returns the backend the CA and Admin services forward requests
// to, and the AIA its OCSP requests (DESIGN.md section 2.1): the backend
// service of the same process when discovery has one, else a client of the
// backend listener dialed with the named service client. The lookup runs on the
// first call, never at startup, because the gRPC client blocks until the
// backend is reachable and the listeners start in any order; a failure is
// returned and the next call tries again. The backend found is kept until
// Close. A BackendLocator is safe for concurrent use.
type BackendLocator struct {
	disco      func() discovery.Discovery
	clients    client.Factory
	clientName string
	server     string

	lock   sync.Mutex
	srv    privpb.BackendServer
	closer io.Closer
	// generation counts the calls of Close: a lookup that started before one
	// keeps nothing
	generation uint64

	// lookups shares one lookup of a generation among the callers that wait
	// for it
	lookups singleflight.Group
}

// NewBackendLocator returns the locator of the backend: disco returns the
// discovery of the process, or nil; clients dials the listener named server
// with the client named clientName when the process has no backend. Either
// may be nil.
func NewBackendLocator(disco func() discovery.Discovery, clients client.Factory, clientName, server string) *BackendLocator {
	return &BackendLocator{
		disco:      disco,
		clients:    clients,
		clientName: clientName,
		server:     server,
	}
}

// NewStaticBackendLocator returns a locator that always returns srv, for
// a service wired to its backend explicitly
func NewStaticBackendLocator(srv privpb.BackendServer) *BackendLocator {
	return &BackendLocator{
		srv: srv,
	}
}

// Backend returns the backend: the one of the process, called directly with
// the context of the caller, or a client of the backend listener. It waits for
// the dial of the client.
func (l *BackendLocator) Backend() (privpb.BackendServer, error) {
	srv, key, generation := l.current()
	if srv != nil {
		return srv, nil
	}
	found, err, _ := l.lookups.Do(key, func() (any, error) {
		return l.lookup(generation)
	})
	if err != nil {
		return nil, err
	}
	return found.(privpb.BackendServer), nil
}

// BackendContext is Backend for a caller that has something to do without the
// backend: it returns when ctx ends, also while the client dials, which can
// take longer. The lookup goes on in the background, once for all the callers
// that wait for it, and a later call gets what it found.
func (l *BackendLocator) BackendContext(ctx context.Context) (privpb.BackendServer, error) {
	if l == nil {
		return nil, errors.New("backend is not configured")
	}
	srv, key, generation := l.current()
	if srv != nil {
		return srv, nil
	}
	found := l.lookups.DoChan(key, func() (any, error) {
		return l.lookup(generation)
	})
	select {
	case res := <-found:
		if res.Err != nil {
			return nil, res.Err
		}
		return res.Val.(privpb.BackendServer), nil
	case <-ctx.Done():
		return nil, errors.WithMessage(ctx.Err(), "the backend is not found yet")
	}
}

// current returns the backend that was found, or nil with the generation of
// the lookup to make and its key in lookups
func (l *BackendLocator) current() (privpb.BackendServer, string, uint64) {
	l.lock.Lock()
	defer l.lock.Unlock()
	return l.srv, strconv.FormatUint(l.generation, 10), l.generation
}

// lookup finds the backend and keeps it. It dials without the lock, so that
// Close does not wait for it: a client that comes after a Close is closed.
func (l *BackendLocator) lookup(generation uint64) (privpb.BackendServer, error) {
	srv, _, _ := l.current()
	if srv != nil {
		return srv, nil
	}
	srv = l.findLocal()
	var closer io.Closer
	if srv == nil {
		if l.clients == nil {
			return nil, errors.New("backend is not configured")
		}
		var err error
		srv, closer, err = l.clients.BackendClient(l.clientName, l.server)
		if err != nil {
			return nil, errors.WithMessage(err, "unable to create the backend client")
		}
	}

	l.lock.Lock()
	stale := l.generation != generation
	if !stale {
		l.srv = srv
		l.closer = closer
	}
	l.lock.Unlock()
	if !stale {
		return srv, nil
	}
	if closer != nil {
		err := closer.Close()
		if err != nil {
			backendLogger.KV(xlog.WARNING,
				"reason", "close_backend_client",
				"err", err.Error())
		}
	}
	return nil, errors.New("the backend locator was closed")
}

// Close closes the client of a remote backend; the next call of Backend
// looks the backend up again. It does not wait for a lookup that is not done:
// the callers of that one get an error.
func (l *BackendLocator) Close() error {
	l.lock.Lock()
	l.generation++
	closer := l.closer
	if closer != nil {
		l.closer = nil
		l.srv = nil
	}
	l.lock.Unlock()
	if closer == nil {
		return nil
	}
	return closer.Close()
}

// findLocal returns the backend service of the process, or nil. Only the
// backend service implements privpb.BackendServer: the CA service that
// forwards to it takes the public requests.
func (l *BackendLocator) findLocal() privpb.BackendServer {
	if l.disco == nil {
		return nil
	}
	disco := l.disco()
	if disco == nil {
		return nil
	}
	var local privpb.BackendServer
	if err := disco.Find("", &local); err != nil {
		return nil
	}
	return local
}
