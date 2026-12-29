package ca

import (
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"fmt"
	"io"
	"regexp"
	"strings"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/dataprotection"
	"google.golang.org/grpc/status"
)

const (
	// orgProviderModelPrefix starts the model of a key provider of an org:
	// the ID of its row follows. The service sets it, so that the key URIs
	// of two orgs that both bring AWS KMS differ.
	orgProviderModelPrefix = "kp-"
	// externalIDBytes is the length of the random external ID of a role
	externalIDBytes = 32
	// temporaryKeyPrefix starts the ID of a temporary AWS access key
	temporaryKeyPrefix = "ASIA"
	// maxCredentialLen bounds a field of the credentials: a service account
	// key file is about 2.5 KB
	maxCredentialLen = 16 * 1024
	// verifyTimeout bounds the requests that verify a key provider
	verifyTimeout = 45 * time.Second
	// DefaultCloseTimeout is how long Close waits for the key providers to
	// close when the configuration gives no limit: as long as a listener
	// waits for its requests in flight by default
	DefaultCloseTimeout = 10 * time.Second
	// closeProviderMsg is the error of a key provider of an org that did not
	// close, with the ID of its row
	closeProviderMsg = "unable to close key provider %s"
	// loadingProviderMsg is the error of a key provider of an org that was
	// still being loaded when Close gave up, with the ID of its row
	loadingProviderMsg = "key provider %s is still being loaded"
	// closePanicMsg is the error of a crypto provider whose Close panicked,
	// before the Go type of what it panicked with
	closePanicMsg = "the close of the provider panicked with a value of type "
	// reasonCloseProvider is the reason of the log of a client of a key
	// provider that did not close
	reasonCloseProvider = "close_key_provider"
	// retireDelay is how long a replaced provider still works when the
	// deployment sets no other time: longer than the request limit of the
	// sample configuration (2 minutes)
	retireDelay = 5 * time.Minute

	// The attributes of the token configuration of a provider
	attrRegion      = "Region="
	attrKeyring     = "Keyring="
	attrEndpoint    = ",Endpoint="
	tokenConfigName = "key_provider.json"
)

// The strict forms of what ends in the comma-separated attributes of a token
// configuration and in the name of a host
var (
	awsRegionRE  = regexp.MustCompile(`^[a-z]{2,4}(-[a-z]{1,16}){1,3}-[0-9]{1,2}$`)
	gcpKeyRingRE = regexp.MustCompile(`^projects/[a-z0-9][a-z0-9.:-]{0,99}/locations/[a-z0-9-]{1,63}/keyRings/[a-zA-Z0-9_-]{1,63}$`)
	awsKeyIDRE   = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	// awsPrincipalRE is one role or user: with the root of an account every
	// identity of the account could take the roles of the orgs
	awsPrincipalRE = regexp.MustCompile(`^arn:aws(-[a-z]+)*:iam::[0-9]{12}:(role|user)/[!-~]{1,576}$`)
	awsRoleRE      = regexp.MustCompile(`^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role/([!-~]+/)?[a-zA-Z0-9_+=,.@-]{1,64}$`)
)

// KeyProviderStore reads the key providers of the orgs. Each method names
// the org, and a provider of another org is not found.
type KeyProviderStore interface {
	// GetKeyProvider returns a key provider of the org
	GetKeyProvider(ctx context.Context, orgID, id uint64) (*model.KeyProvider, error)
	// GetOrgKeyProviders returns the key providers of the org, oldest first
	GetOrgKeyProviders(ctx context.Context, orgID uint64) (model.KeyProviderSlice, error)
}

// OrgKeyProvidersConfig is what the deployment sets for the key providers of
// the orgs
type OrgKeyProvidersConfig struct {
	// Enabled lets the orgs register key providers and use them for new
	// issuers. Without it the issuers that have their key in one still work.
	Enabled bool
	// AWSPrincipal is the ARN the trust policy of a role names: what the
	// signing instances run as. A role is refused without it.
	AWSPrincipal string
	// AWSEndpoint is the address of a KMS emulator, for development
	AWSEndpoint string
	// TTL is how long a loaded provider is kept: a change made by another
	// instance is visible after it. Zero is DefaultCacheTTL.
	TTL time.Duration
	// Size is the number of providers kept in memory. Zero is
	// DefaultCacheSize.
	Size int
	// Load loads a crypto provider with the credentials of an org; nil is
	// cryptoprov.LoadProviderWithCredentials
	Load func(cfg cryptoprov.TokenConfig, creds *cryptoprov.Credentials) (cryptoprov.Provider, error)
	// CheckRole checks that a role is assumed with its external ID only; nil
	// is awskmscrypto.CheckRoleExternalID
	CheckRole func(ctx context.Context, cfg cryptoprov.TokenConfig, creds *cryptoprov.AWSCredentials) error
	// Account returns the ID of the AWS account of an access key; nil asks
	// the STS of the region. With AWSEndpoint it is always the same one: an
	// emulator has no STS and takes any access key.
	Account func(ctx context.Context, region string, creds *cryptoprov.AWSCredentials) (string, error)
	// RetireDelay is how long a replaced provider still works: a closed one
	// refuses to sign, so it is longer than a request runs, which can hold an
	// issuer built with it. Zero is five minutes.
	RetireDelay time.Duration
	// CloseTimeout is how long Close waits for the providers to close, and
	// for those that are being loaded: a provider of xpki waits in its Close
	// for its operations in flight, and one that gets no answer would keep
	// the process from ending. Zero or less is DefaultCloseTimeout.
	CloseTimeout time.Duration
}

// OrgKeyProviders loads the key providers the orgs bring: an account of AWS
// KMS or of Google Cloud KMS, signed in to with the credentials of the org
// and never with the identity of the process.
//
// A provider is found by the ID of its row in its org, never by a key URI.
// The loaded ones are kept for the TTL; one whose row changed is replaced
// and retired, and Registry builds its issuers again. A provider is in
// memory or retired, never neither: one that leaves the memory is retired by
// the cache (retire), and one that is not added to it is retired when it is
// loaded.
//
// Once Forget or Refresh has returned, the memory has no version of the
// provider that is older than the row the caller stored or found, and no
// lookup that read a row of that org before puts its provider there; the
// lookup still returns that provider to its caller, a request that ran beside
// the change, retired, so that an issuer built with it is built again by the
// next lookup. Every org has a generation for that (gens), as the registry
// has for the resolutions of its labels: Forget and Refresh raise the one of
// the org, every time and as one step with what they remove, and a lookup
// takes the generation before it reads the DB and keeps its provider only
// under the same one (load). A row never replaces a newer one in memory.
//
// Refresh adds no provider where the memory has none: it cannot tell the row
// of the last change from one that arrives late, after a newer one left the
// memory. The next lookup reads the row, and is the one that reports a row
// that does not load.
//
// An instance that did not make the change keeps the former provider until
// the TTL, and a request that already has an issuer or a signer of a retired
// provider goes on with it until the provider is closed (RetireDelay).
//
// Close ends it: the providers in memory and the retired ones that are still
// open are closed at once, and nothing is loaded afterwards
// (ErrOrgKeyProvidersClosed). It waits for them, and for a load that is on
// its way, for CloseTimeout at most, and for no lock that a load holds. The
// registry closes the key providers of its
// Keys with itself (Registry.Close); one that serves no registry is closed by
// what made it. What keeps nothing in memory still answers afterwards: the
// settings (CheckEnabled, Metadata), the rows (NewRow, WithCredentials, Pb)
// and Verify, which closes the client it opens.
//
// It is safe for concurrent use, and a nil value has no provider.
type OrgKeyProviders struct {
	store KeyProviderStore
	dp    dataprotection.Provider
	cfg   OrgKeyProvidersConfig
	// clouds are the clouds an org can register an account of, with what
	// the build has of each (orgProviderClouds); they do not change
	clouds []orgProviderCloud
	// loaded has the providers by the ID of the row; its goroutine runs
	// until Close
	loaded *ttlCache[uint64, *KeyProvider]
	// gens are the generations of the key providers of the orgs, each picked
	// by genStripe: Forget and Refresh raise the one of the org of the
	// provider, and a lookup that read the DB under another one does not keep
	// what it loads. A generation is of an org and not of a provider: a
	// lookup by name (Keys.Provider) reads the providers of the org before it
	// knows which one it loads. Two providers of an org, and two orgs with
	// one generation, cost each other a provider that is loaded again.
	gens [genStripes]atomic.Uint64
	// mu serializes the changes that the lookups, Refresh and Forget make of
	// loaded, and makes each one step with the change or the comparison of a
	// generation. It is held while a provider is loaded, which makes no
	// request to a cloud, so that the lookups of one row load one provider.
	// It is not held over a read of the DB, and a lookup that is served from
	// memory does not take it. Close does not take it either: it empties
	// loaded and raises the generations beside what holds mu, which then
	// finds the memory closed (ttlCache.Add, closed).
	mu sync.Mutex

	// closed is set by Close, without mu, before it empties the memory: a
	// lookup then loads no provider, and one that is loading keeps none
	closed atomic.Bool
	// closing runs Close once, and closeErr is what it returned
	closing  sync.Once
	closeErr error

	// retiring has the retired providers that Close has not taken and that
	// their timer has not taken out: those that wait for RetireDelay, those
	// that their timer is closing, and, once Close has begun, those that are
	// retired until it takes its last list, which get no timer. It is nil
	// after that take (drained): a provider that is retired then is closed
	// at once and kept nowhere. Whoever takes a provider out of retiring
	// reports the error of its close, and once Close has begun only Close
	// takes one out (Close). retiringMu guards both, and what follows, and
	// is the last lock taken: retire runs under the lock of the cache, and
	// under mu when a lookup or a change removes a provider.
	retiringMu sync.Mutex
	retiring   map[*KeyProvider]*retiredProvider
	drained    bool
	// loading has the loads that are on their way, each from before the
	// credentials of its row are read until its provider is in memory or
	// retired: Close waits for them, within its limit, and takes mu for
	// none of them. retiringMu guards it.
	loading map[*providerLoad]struct{}
	// unclosed is the number of the retired providers whose close has not
	// ended: once Close has returned, those it left behind. It changes with
	// the done of a provider, under retiringMu (closeOnce), so whoever
	// reads it under that lock sees no provider counted whose done is
	// closed, and none missing whose done is open. The tests read it.
	unclosed int
	// after returns the channel that ends the wait of Close for the
	// providers: time.After, or the one of a test
	after func(d time.Duration) <-chan time.Time
	// held is nil but in a test, which holds a load with it: it runs when
	// the provider of a load is in memory or retired, before the load ends
	// (endLoaded)
	held func()
}

// providerLoad is the load of the provider of a row that is on its way
type providerLoad struct {
	rowID uint64
	// done is closed when the load has ended: its provider is then in
	// memory or retired, or there is none
	done chan struct{}
	// ended is set with done, under retiringMu: a load ends once
	ended bool
}

// retiredProvider is a retired provider on its way to being closed: by its
// timer after RetireDelay, or by Close before. Whichever comes first closes
// it, and the other one waits for that close; one of the two reports its
// error (Close).
type retiredProvider struct {
	kp *KeyProvider
	// timer closes the provider after RetireDelay; a provider that is
	// retired after Close began has none
	timer *time.Timer
	once  sync.Once
	// done is closed when the close of the provider has ended, with its
	// error in err
	done chan struct{}
	err  error
}

// closeOnce closes a retired provider unless a call before did or does,
// which it then waits for. The provider is closed under no lock; its error,
// its done and the count of the providers that are not closed then change
// together, under retiringMu.
func (o *OrgKeyProviders) closeOnce(r *retiredProvider) {
	r.once.Do(func() {
		err := CloseCrypto(r.kp.Provider)
		o.retiringMu.Lock()
		defer o.retiringMu.Unlock()
		r.err = err
		o.unclosed--
		close(r.done)
	})
}

// Validate checks the settings that NewOrgKeyProviders refuses, which runs it:
// the endpoint and the AWS principal. It builds nothing, so what checks a
// configuration without building the providers runs it alone.
func (cfg *OrgKeyProvidersConfig) Validate() error {
	if strings.ContainsAny(cfg.AWSEndpoint, ",=") {
		return errors.New("invalid endpoint of the key providers of orgs")
	}
	if cfg.AWSPrincipal != "" && !awsPrincipalRE.MatchString(cfg.AWSPrincipal) {
		return errors.New("invalid AWS principal of the key providers of orgs: the ARN of an IAM role or user is expected")
	}
	return nil
}

// NewOrgKeyProviders returns the key providers of the orgs over their rows.
// The data protection provider wraps their credentials. Its memory runs a
// goroutine until Close.
func NewOrgKeyProviders(store KeyProviderStore, dp dataprotection.Provider, cfg OrgKeyProvidersConfig) (*OrgKeyProviders, error) {
	if store == nil {
		return nil, errors.New("the store of the key providers is required")
	}
	if dp == nil {
		return nil, errors.New("the key providers of orgs need a data protection provider")
	}
	err := cfg.Validate()
	if err != nil {
		return nil, err
	}
	if cfg.Load == nil {
		cfg.Load = cryptoprov.LoadProviderWithCredentials
	}
	if cfg.CheckRole == nil {
		cfg.CheckRole = awskmscrypto.CheckRoleExternalID
	}
	if cfg.Account == nil {
		cfg.Account = accessKeyAccount
		if cfg.AWSEndpoint != "" {
			cfg.Account = emulatorAccount
		}
	}
	cfg.RetireDelay = cmp.Or(cfg.RetireDelay, retireDelay)
	if cfg.CloseTimeout <= 0 {
		cfg.CloseTimeout = DefaultCloseTimeout
	}
	o := &OrgKeyProviders{
		store:    store,
		dp:       dp,
		cfg:      cfg,
		clouds:   orgProviderClouds(),
		retiring: map[*KeyProvider]*retiredProvider{},
		loading:  map[*providerLoad]struct{}{},
		after:    time.After,
	}
	o.loaded = newTTLCache(cmp.Or(cfg.Size, DefaultCacheSize), o.retire, cmp.Or(cfg.TTL, DefaultCacheTTL))
	return o, nil
}

// Close closes the key providers of the orgs: those in memory, the retired
// ones whose time to close has not come, whose timers it stops, and it waits
// for the ones that their timer is closing. It stops the memory, which then
// keeps nothing, and raises every generation, as Purge of the registry does,
// so a lookup that read a row before adds no provider afterwards: it fails
// with ErrOrgKeyProvidersClosed, as every later lookup and Refresh do, and
// opens no client.
//
// A lookup or a Refresh that is loading a provider when Close begins is
// waited for, within the same limit, and Close takes no lock that the load
// holds: a load that does not return, in the data protection provider or in
// the Load of the configuration, does not keep Close from returning. A load
// that ends in time has its provider closed by Close; one that is still on
// its way at the limit is an error with the ID of its row (ErrCloseTimeout)
// and is left behind. Either way the load returns no provider: whenever it
// ends, the lookup or the Refresh fails with ErrOrgKeyProvidersClosed, as
// does one whose sign-in fails after Close began, and its provider is closed
// once, by Close, or at once when a load that was left behind retires it.
// The end of a load and what it returns are decided in one step (endLoad): a
// load that Close waits for or names in its error never returns a provider,
// and one that ended before Close began is not waited for and returns its
// provider, which Close closes as it closes one that a caller holds. A
// lookup, a Refresh or a Forget that begins after Close does not wait for a
// load.
//
// Close does not stop what uses a provider: a caller that still holds one, or
// a signer or an issuer of one, gets the error of the closed provider at its
// next request. The crypto providers of xpki wait in their own Close for the
// requests they have in flight, and such a request may get no answer, so
// Close closes the providers beside each other and waits for all of them for
// CloseTimeout at most: the end of a process never waits for a provider
// without a limit. One that has not closed by then is left behind, still
// closing on a goroutine of its own, and is an error (ErrCloseTimeout).
//
// One rule says who reports the error of a retired provider, which is closed
// once whoever closes it (closeOnce): from the moment Close begins until it
// has taken its last list, every retired provider is the one of Close. One
// that is in retiring then stays there until Close takes it, also when its
// timer fires meanwhile; one that is retired then, by the memory that Close
// empties or by a load that ends, enters retiring with no timer and begins
// to close at once; and Close returns the error of each, once, which nothing
// else reports. Outside of that time a provider is not the one of Close, and
// the error of its close is logged, once: by its timer, which took it out of
// retiring before Close began, or by a load that Close left behind at its
// limit, which retires its provider after the last take, when Close has
// returned an error with its row. What retires a provider (retire) and what
// ends a close of a timer (closeRetired) read under retiringMu whether Close
// has begun, and Close takes its lists under it: that makes the rule hold in
// every order of a timer, of a load and of the takes.
//
// It returns the errors of the providers that did not close, each with the ID
// of its row; the others are closed all the same, also when the Close of one
// panics, which is its error. Later and concurrent calls wait for the first
// one and return what it returned. A nil value has nothing to close.
func (o *OrgKeyProviders) Close() error {
	if o == nil {
		return nil
	}
	o.closing.Do(func() {
		o.closeErr = o.close()
	})
	return o.closeErr
}

// close is Close, once. It does not take mu, which a load holds while it
// signs in: from here on the memory takes no provider (ttlCache.Add), a load
// that begins fails (beginLoad), and one that has not ended returns the
// closed error, with what it loaded retired (endLoad, endLoaded).
func (o *OrgKeyProviders) close() error {
	// from here on nothing is retired on a timer (retire)
	o.closed.Store(true)
	// every provider in memory leaves it, which retires it
	o.loaded.Close()
	for i := range o.gens {
		o.gens[i].Add(1)
	}
	// the retired providers until now, those with a timer among them, and
	// the loads on their way; a load that ends from here on retires its
	// provider into the new list, for the last take
	o.retiringMu.Lock()
	retiring := o.takeRetiring(false)
	loads := make([]*providerLoad, 0, len(o.loading))
	for l := range o.loading {
		loads = append(loads, l)
	}
	o.retiringMu.Unlock()

	timeout := o.after(o.cfg.CloseTimeout)
	expired := false
	// ended waits for the channel for what is left of the limit, and
	// reports whether it is closed
	ended := func(done <-chan struct{}) bool {
		if !expired {
			select {
			case <-done:
				return true
			case <-timeout:
				expired = true
			}
		}
		// after the limit: what has ended meanwhile, without a wait
		select {
		case <-done:
			return true
		default:
			return false
		}
	}
	var errs error
	for _, l := range loads {
		if !ended(l.done) {
			errs = errors.Join(errs, errors.WithMessagef(ErrCloseTimeout, loadingProviderMsg, xdb.IDString(l.rowID)))
		}
	}
	// what the loads that ended retired; a provider that is retired from
	// here on, by a load that is left behind, is closed and logged by that
	// load (retire)
	o.retiringMu.Lock()
	retiring = append(retiring, o.takeRetiring(true)...)
	o.retiringMu.Unlock()
	for _, r := range retiring {
		err := error(ErrCloseTimeout)
		if ended(r.done) {
			err = r.err
		}
		if err != nil {
			errs = errors.Join(errs, errors.WithMessagef(err, closeProviderMsg, xdb.IDString(r.kp.RowID)))
		}
	}
	return errs
}

// takeRetiring takes the retired providers out of retiring for Close, which
// returns the error of each. It stops the timer of one that has one, and
// begins to close it on a goroutine of its own; the others are closing since
// they were retired. The list starts again, or ends when drained is set: a
// provider that is retired afterwards is closed at once, and Close does not
// have it. The caller holds retiringMu.
func (o *OrgKeyProviders) takeRetiring(drained bool) []*retiredProvider {
	list := make([]*retiredProvider, 0, len(o.retiring))
	for _, r := range o.retiring {
		if r.timer != nil {
			// a timer that fired meanwhile closes the provider or waits
			// for this close, and reports nothing (closeRetired)
			r.timer.Stop()
			go o.closeOnce(r)
		}
		list = append(list, r)
	}
	o.retiring = map[*KeyProvider]*retiredProvider{}
	if drained {
		o.retiring = nil
		o.drained = true
	}
	return list
}

// beginLoad counts a load of the provider of a row that is about to sign
// in, so that Close knows of it; after Close none begins. The caller holds
// mu and ends the load when its provider is in memory or retired (endLoaded)
// or when it has none (endLoad), and defers dropLoad for a load that panics.
func (o *OrgKeyProviders) beginLoad(rowID uint64) (*providerLoad, error) {
	o.retiringMu.Lock()
	defer o.retiringMu.Unlock()
	// under retiringMu: Close has not listed the loads, or this one fails
	err := o.check()
	if err != nil {
		return nil, err
	}
	l := &providerLoad{
		rowID: rowID,
		done:  make(chan struct{}),
	}
	o.loading[l] = struct{}{}
	return l, nil
}

// endLoad ends a load that beginLoad counted, and decides what its caller
// gets, as one step under the lock with which Close lists the loads. When
// Close has not begun, the load is not one that Close waits for or names: its
// caller gets what it loaded, which Close closes later with the memory or
// with the retired providers, or cause, the error of a load that did not
// sign in. When Close has begun, the caller gets ErrOrgKeyProvidersClosed,
// whether Close waits for the load or left it behind: Close has closed its
// provider or will, so the load returns none. A cause is then the secondary
// error of what is returned, for the log, and is not what errors.Is finds: a
// load that Close did not wait for often fails because the process is ending.
//
// Nothing runs between the decision and the end of the load: what a load
// does afterwards, its log among it, Close does not wait for. A load that
// has ended is left as it is, and the call returns nil.
func (o *OrgKeyProviders) endLoad(l *providerLoad, cause error) error {
	o.retiringMu.Lock()
	if l.ended {
		o.retiringMu.Unlock()
		return nil
	}
	closed := o.closed.Load()
	l.ended = true
	delete(o.loading, l)
	close(l.done)
	o.retiringMu.Unlock()
	if !closed {
		return cause
	}
	err := errors.WithStack(ErrOrgKeyProvidersClosed)
	if cause != nil {
		err = errors.WithSecondaryError(err, cause)
	}
	return err
}

// endLoaded ends a load whose provider is in memory or retired (endLoad). A
// load that ends after Close began has the closed error for its caller, and
// its provider leaves the memory when Close has not emptied it yet, so that
// it is retired when the caller has the error. The caller holds mu, under
// which only Close takes a provider out of memory.
func (o *OrgKeyProviders) endLoaded(l *providerLoad, kp *KeyProvider) error {
	if o.held != nil {
		o.held()
	}
	err := o.endLoad(l, nil)
	if err != nil {
		o.loaded.Remove(kp.RowID)
	}
	return err
}

// dropLoad ends a load that did not reach its end, when what signs in
// panics, so that Close does not wait for it; it is deferred, and does
// nothing for a load that has ended
func (o *OrgKeyProviders) dropLoad(l *providerLoad) {
	_ = o.endLoad(l, nil)
}

// check returns ErrOrgKeyProvidersClosed after Close
func (o *OrgKeyProviders) check() error {
	if o.closed.Load() {
		return errors.WithStack(ErrOrgKeyProvidersClosed)
	}
	return nil
}

// orgProviderCloud is a cloud whose key management service an org can
// register an account of
type orgProviderCloud struct {
	cloud pb.KeyProviderCloud_Enum
	// manufacturer of the crypto providers of the cloud (keyURINames)
	manufacturer string
	// excluded is why the binary was built without the provider of the
	// cloud; empty when it has it
	excluded string
}

// orgProviderClouds returns the clouds of the key providers of the orgs, in
// the order in which they are offered, with what the build has of each
func orgProviderClouds() []orgProviderCloud {
	return []orgProviderCloud{
		{
			cloud:        pb.KeyProviderCloud_AWS,
			manufacturer: awskmscrypto.ProviderName,
			excluded:     awskmscrypto.ExcludedReason(),
		},
		{
			cloud:        pb.KeyProviderCloud_GCP,
			manufacturer: gcpkmscrypto.ProviderName,
			excluded:     gcpkmscrypto.ExcludedReason(),
		},
	}
}

// orgProviderOptions returns what an org can register of the clouds: one
// option for each cloud that the build has the provider of, with the forms
// of the credentials that parseCredentials admits for it, the one to prefer
// first. A role is a form of AWS only when the deployment takes roles.
func orgProviderOptions(clouds []orgProviderCloud, roles bool) []*pb.OrgKeyProviderOption {
	options := make([]*pb.OrgKeyProviderOption, 0, len(clouds))
	for _, c := range clouds {
		if c.excluded != "" {
			continue
		}
		var forms []pb.KeyProviderCredentialForm_Enum
		switch c.cloud {
		case pb.KeyProviderCloud_AWS:
			if roles {
				forms = append(forms, pb.KeyProviderCredentialForm_Role)
			}
			forms = append(forms, pb.KeyProviderCredentialForm_AccessKey)
		case pb.KeyProviderCloud_GCP:
			forms = append(forms, pb.KeyProviderCredentialForm_ServiceAccountKey)
		}
		options = append(options, &pb.OrgKeyProviderOption{
			Cloud:        c.cloud,
			Manufacturer: c.manufacturer,
			Forms:        forms,
		})
	}
	return options
}

// Metadata returns what the deployment takes of the key providers of the
// orgs, for the server metadata: whether an org can register one, and of
// which clouds with which forms of credentials (orgProviderOptions). An AWS
// role needs the principal that its trust policy names. An instance without
// them, a nil receiver, takes none.
func (o *OrgKeyProviders) Metadata() *pb.OrgKeyProvidersMetadata {
	if o.CheckEnabled() != nil {
		return new(pb.OrgKeyProvidersMetadata)
	}
	return &pb.OrgKeyProvidersMetadata{
		Enabled:   true,
		Providers: orgProviderOptions(o.clouds, o.takesRoles()),
	}
}

// checkCloud refuses the cloud of a new provider when the binary was built
// without the provider of that cloud: its credentials could never be
// verified. The server metadata does not list such a cloud.
func (o *OrgKeyProviders) checkCloud(cloud pb.KeyProviderCloud_Enum) error {
	for _, c := range o.clouds {
		if c.cloud == cloud && c.excluded != "" {
			return invalidKeyProvider("the server takes no key provider of %s", cloud.DisplayName())
		}
	}
	return nil
}

// CheckEnabled returns ErrOrgKeyProvidersDisabled when the deployment takes
// no key provider of an org
func (o *OrgKeyProviders) CheckEnabled() error {
	if o == nil || !o.cfg.Enabled {
		return errors.WithStack(ErrOrgKeyProvidersDisabled)
	}
	return nil
}

// rows returns the key providers of the org that a new issuer can use; none
// when the feature is off
func (o *OrgKeyProviders) rows(ctx context.Context, orgID xdb.ID) (model.KeyProviderSlice, error) {
	if o.CheckEnabled() != nil {
		return nil, nil
	}
	rows, err := o.store.GetOrgKeyProviders(ctx, orgID.UInt64())
	if err != nil {
		return nil, errors.WithMessage(err, "unable to read the key providers of the org")
	}
	return rows, nil
}

// describeOrgProvider returns the key provider of a row without its crypto
// provider
func describeOrgProvider(row *model.KeyProvider) *KeyProvider {
	manufacturer, _ := keyURINames(row)
	return &KeyProvider{
		Name:           row.Name,
		Description:    row.Description,
		AuthorityTypes: row.GetTypes(),
		Orgs:           []uint64{row.OrgID.UInt64()},
		RowID:          row.ID.UInt64(),
		Version:        row.UpdatedAt.UTC(),
		manufacturer:   manufacturer,
	}
}

// byID returns the key provider of the org with the row ID: the one in
// memory, or the one of its row, which is kept in memory unless the org
// forgot or refreshed a provider since the read began (load)
func (o *OrgKeyProviders) byID(ctx context.Context, orgID, id uint64) (*KeyProvider, error) {
	if o == nil {
		return nil, errors.WithStack(ErrOrgKeyProvidersDisabled)
	}
	err := o.check()
	if err != nil {
		return nil, err
	}
	if kp, ok := o.loaded.Get(id); ok && kp.AdmitsOrg(xdb.NewID(orgID)) {
		return kp, nil
	}
	gen := o.generation(orgID)
	row, err := o.store.GetKeyProvider(ctx, orgID, id)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, errors.WithStack(ErrKeyProviderNotFound)
		}
		return nil, errors.WithMessage(err, "unable to read the key provider")
	}
	return o.load(ctx, gen, row)
}

// generation returns the generation of the org, for a lookup that is about
// to read rows of its key providers from the DB; a nil value has one
// generation
func (o *OrgKeyProviders) generation(orgID uint64) uint64 {
	if o == nil {
		return 0
	}
	return o.gens[genStripe(orgID)].Load()
}

// load returns the key provider of a row that a lookup read from the DB
// under the generation of its org: the one in memory when the row is not
// newer, else a new one, which takes its place unless the org forgot or
// refreshed a provider since. The row may then be older than that change:
// its provider is returned to the caller, whose request ran beside the
// change, and is not kept. It is retired from the start, so what the caller
// builds with it is built again, and it is closed as a retired one is. The
// older provider that the row would have replaced does not stay in memory
// either, and the next lookup reads the row again. A provider in memory
// that is not older than the row stays, and is the one returned: the rows of
// a provider have versions, so what was added since the change is known not
// to be superseded by this row. After Close nothing is loaded: the lookup
// fails with ErrOrgKeyProvidersClosed, also one that had not ended when
// Close began (endLoad), whose provider is closed and not returned, or whose
// sign-in failed, whatever with. One that ended before returns its
// provider, which Close closes as it closes one that a caller holds. A
// lookup that begins after Close does not wait for mu.
func (o *OrgKeyProviders) load(ctx context.Context, gen uint64, row *model.KeyProvider) (*KeyProvider, error) {
	if row.Status != pb.KeyProviderStatus_Active {
		return nil, errors.WithMessage(ErrKeyProviderNotActive, row.Name)
	}
	// before mu, which a load that does not return holds: the lookup read
	// its row after the check of byID
	err := o.check()
	if err != nil {
		return nil, err
	}
	kp := describeOrgProvider(row)
	o.mu.Lock()
	defer o.mu.Unlock()
	err = o.check()
	if err != nil {
		return nil, err
	}
	if current, ok := o.loaded.Get(kp.RowID); ok && !kp.Version.After(current.Version) {
		return current, nil
	}
	loading, err := o.beginLoad(kp.RowID)
	if err != nil {
		return nil, err
	}
	defer o.dropLoad(loading)
	err = o.signIn(ctx, row, kp)
	if err != nil {
		return nil, o.endLoad(loading, err)
	}
	// Add does not retire what it replaces
	o.loaded.Remove(kp.RowID)
	status := "key_provider_loaded"
	// the memory of closed providers keeps nothing
	if o.gens[genStripe(row.OrgID.UInt64())].Load() != gen || !o.loaded.Add(kp.RowID, kp) {
		o.retire(kp.RowID, kp)
		status = "key_provider_not_kept"
	}
	// Close does not wait for mu, so it may have run since the check
	// above: the load ends, and learns in the same step whether Close
	// began before. It then has closed the provider or will, with the
	// memory or as a retired one, and the caller gets none.
	err = o.endLoaded(loading, kp)
	if err != nil {
		return nil, err
	}
	// the load has ended: Close does not wait for what follows
	logger.ContextKV(ctx, xlog.DEBUG,
		"status", status,
		"key_provider_id", idString(row.ID),
		"org_id", idString(row.OrgID),
		"key_provider", row.Name)
	return kp, nil
}

// signIn gives the provider the crypto provider of its row, with the
// credentials of the row; it makes no request
func (o *OrgKeyProviders) signIn(ctx context.Context, row *model.KeyProvider, kp *KeyProvider) error {
	creds, err := o.credentials(ctx, row)
	if err != nil {
		return err
	}
	kp.Provider, err = o.open(row, creds)
	return err
}

// Refresh tells the row that a change of this instance stored. When the
// provider in memory is of an older row, it is replaced by one of this row
// and retired, so the issuers built with the former credentials are built
// again. When it is of this row or of a newer one, another lookup read the
// row first or the row arrived late, and the memory stays as it is. When no
// provider is in memory, none is added: the row may be late too, after a
// newer one left the memory, so the next lookup reads the row from the DB.
//
// Once it has returned, with an error or without, the memory has no older
// version of the provider than the row, and no lookup that read a row of the
// org before adds one (load): the generation of the org is raised in every
// case, also when the memory stays as it is, since the provider in it can
// leave, by the size of the memory or by the TTL, before such a lookup goes
// on, which then has nothing to compare its row with. So every Refresh has
// the lookups of its org that are on their way load once more. A row that
// is not Active or does not load is an error, and leaves no provider in
// memory; a row of a provider that is not in memory is not loaded, so its
// error is the one of the next lookup. After Close the memory has no
// provider and gets none: Refresh returns ErrOrgKeyProvidersClosed, also one
// whose load had not ended when Close began (endLoad), whose provider is
// closed, or whose sign-in failed. A Refresh that begins after Close does
// not wait for mu; one that waited for it when Close ran gets the error when
// it has mu. One that has nothing to load, since the memory has the row, a
// newer one or no provider of it, returns nil also when Close ran beside
// it: the memory has no older provider, which is what it promises.
func (o *OrgKeyProviders) Refresh(ctx context.Context, row *model.KeyProvider) error {
	if o == nil {
		return errors.WithStack(ErrOrgKeyProvidersDisabled)
	}
	// before mu, which a load that does not return holds
	err := o.check()
	if err != nil {
		return err
	}
	kp := describeOrgProvider(row)
	o.mu.Lock()
	defer o.mu.Unlock()
	err = o.check()
	if err != nil {
		return err
	}
	orgID := row.OrgID.UInt64()
	current, ok := o.loaded.Peek(kp.RowID)
	if ok && !kp.Version.After(current.Version) {
		// the provider stays, and what a lookup read before does not follow it
		o.gens[genStripe(orgID)].Add(1)
		return nil
	}
	o.drop(orgID, kp.RowID)
	if row.Status != pb.KeyProviderStatus_Active {
		return errors.WithMessage(ErrKeyProviderNotActive, row.Name)
	}
	if !ok {
		return nil
	}
	loading, err := o.beginLoad(kp.RowID)
	if err != nil {
		return err
	}
	defer o.dropLoad(loading)
	err = o.signIn(ctx, row, kp)
	if err != nil {
		return o.endLoad(loading, err)
	}
	if !o.loaded.Add(kp.RowID, kp) {
		// Close ran while the provider signed in
		o.retire(kp.RowID, kp)
	}
	// Close does not wait for mu: the load ends, and learns in the same
	// step whether Close began before, which then has closed the provider
	// or will
	err = o.endLoaded(loading, kp)
	if err != nil {
		return err
	}
	// the load has ended: Close does not wait for what follows
	logger.ContextKV(ctx, xlog.DEBUG,
		"status", "key_provider_replaced",
		"key_provider_id", idString(row.ID),
		"org_id", idString(row.OrgID),
		"key_provider", row.Name)
	return nil
}

// Forget drops the key provider of the org from memory, after its row is
// deleted or found to be another one than the one in memory. A lookup that
// read a row of the org before does not put its provider there afterwards
// (load), also when no provider was in memory: the next lookup reads the row.
//
// The org is the one of the row, whose generation the lookups compare, and
// nothing checks it: with another org the provider is removed all the same
// and the generation of that org is raised, so a lookup of the right org that
// is on its way still adds what it read. Every caller passes the org of the
// row it read or stored. The row is not the argument: the caller may have
// found it deleted.
func (o *OrgKeyProviders) Forget(orgID, id uint64) {
	// after Close the memory is empty, and mu may be held by a load that
	// does not return; a call that waited for mu when Close ran goes on
	// when it has it, and finds nothing to drop
	if o == nil || o.closed.Load() {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.drop(orgID, id)
}

// drop removes the provider from memory, which retires it, and raises the
// generation of its org, as one step for the providers that the lookups add:
// the caller holds mu
func (o *OrgKeyProviders) drop(orgID, id uint64) {
	o.loaded.Remove(id)
	o.gens[genStripe(orgID)].Add(1)
}

// retire marks a provider that left the memory, or that a lookup does not
// add to it, and has it closed, on another goroutine: the cache calls retire
// under its lock, so it never waits for a close. Before Close begins the
// provider is closed by a timer, after RetireDelay, or by Close when it runs
// before. Once Close has begun no timer is started: the provider begins to
// close at once and waits in retiring for Close, which returns its error.
// After the last take of Close only a load that Close left behind retires a
// provider, the one it loaded: it is closed at once too, and its error is
// logged (closeLeft).
func (o *OrgKeyProviders) retire(_ uint64, kp *KeyProvider) {
	kp.retired.Store(true)
	r := &retiredProvider{
		kp:   kp,
		done: make(chan struct{}),
	}
	o.retiringMu.Lock()
	o.unclosed++
	// closed is read under retiringMu, under which Close takes its lists:
	// it is set before the first take, so every provider with a timer is in
	// retiring by then, or closed by its timer, and none gets one later
	closing, drained := o.closed.Load(), o.drained
	switch {
	case drained:
	case closing:
		o.retiring[kp] = r
	default:
		r.timer = time.AfterFunc(o.cfg.RetireDelay, func() {
			o.closeRetired(r)
		})
		o.retiring[kp] = r
	}
	o.retiringMu.Unlock()
	switch {
	case drained:
		go o.closeLeft(r)
	case closing:
		go o.closeOnce(r)
	}
}

// closeRetired closes a retired provider when its timer fires, unless Close
// is closing it, which it then waits for. The provider stays in retiring
// until its close has ended. Whether Close has begun is read in the step
// that takes the provider out: when it has not, the provider leaves
// retiring here, Close never sees it, and the error of its close is logged,
// since the timer has nobody to return it to. When Close has begun, the
// provider is the one of Close, which has taken it or will: it stays where
// it is, and this call reports nothing, also when it closed the provider
// itself.
func (o *OrgKeyProviders) closeRetired(r *retiredProvider) {
	o.closeOnce(r)
	o.retiringMu.Lock()
	closing := o.closed.Load()
	if !closing {
		delete(o.retiring, r.kp)
	}
	o.retiringMu.Unlock()
	if !closing {
		logClose(r)
	}
}

// closeLeft closes the provider that a load retires after the last take of
// Close, which left that load behind and has returned an error with its row:
// the error of the close is logged
func (o *OrgKeyProviders) closeLeft(r *retiredProvider) {
	o.closeOnce(r)
	logClose(r)
}

// logClose logs the error of a retired provider that did not close, by the
// ID of its row: nothing is asked of a provider that did not close
func logClose(r *retiredProvider) {
	if r.err == nil {
		return
	}
	logger.KV(xlog.WARNING,
		"reason", reasonCloseProvider,
		"key_provider_id", xdb.IDString(r.kp.RowID),
		"err", r.err.Error())
}

// closePanicError is the error of a crypto provider whose Close panicked. It
// has the Go type of the value of the panic and never the value: a provider
// can panic with what it was configured with, the PIN of a token among it,
// and the error of a close is logged. For the same reason it has no stack of
// the panic.
type closePanicError struct {
	// kind is the Go type of the value of the panic
	kind string
}

// Error returns the fixed text and the type
func (e *closePanicError) Error() string {
	return closePanicMsg + e.kind
}

// CloseCrypto ends the client of a crypto provider, when it has one, and
// returns its error, for what loaded the provider and closes it. A Close that
// panics is an error too, so that the caller goes on with its other
// providers: the error says that it panicked and with a value of which Go
// type, and has nothing of the value.
func CloseCrypto(prov cryptoprov.Provider) (err error) {
	c, ok := prov.(io.Closer)
	if !ok {
		return nil
	}
	defer func() {
		if cause := recover(); cause != nil {
			err = &closePanicError{kind: fmt.Sprintf("%T", cause)}
		}
	}()
	return c.Close()
}

// closeProvider ends the client that this package opened for one call with
// the row of a key provider, and logs its error: the caller has nobody to
// return it to. The log has the ID of the row: nothing but its Close is
// asked of the provider, so the client is closed whatever the provider says
// of itself.
func closeProvider(row *model.KeyProvider, prov cryptoprov.Provider) {
	err := CloseCrypto(prov)
	if err != nil {
		logger.KV(xlog.WARNING,
			"reason", reasonCloseProvider,
			"key_provider_id", idString(row.ID),
			"err", err.Error())
	}
}

// NewOrgKeyProviderRequest describes a key provider an org registers
type NewOrgKeyProviderRequest struct {
	// ID of the row, which the credentials are bound to
	ID xdb.ID
	// OrgID is the owning org
	OrgID xdb.ID
	// Name of the provider, unique in the org
	Name string
	// Description of the provider
	Description string
	// Cloud of the account
	Cloud pb.KeyProviderCloud_Enum
	// Region of an AWS provider
	Region string
	// KeyRing of a Google Cloud provider
	KeyRing string
	// AuthorityTypes are the authority types whose keys the provider takes
	AuthorityTypes []pb.AuthorityType_Enum
	// Credentials of the account; nil when the org gives them later
	Credentials *pb.KeyProviderCredentials
}

// NewRow returns the Pending row of a key provider an org registers, with its
// credentials wrapped. A provider of AWS gets the external ID of its roles,
// which stays with the row. A refused request is ErrInvalidKeyProvider.
func (o *OrgKeyProviders) NewRow(ctx context.Context, req *NewOrgKeyProviderRequest) (*model.KeyProvider, error) {
	err := o.CheckEnabled()
	if err != nil {
		return nil, err
	}
	err = o.checkCloud(req.Cloud)
	if err != nil {
		return nil, err
	}
	row := &model.KeyProvider{
		ID:          req.ID,
		OrgID:       req.OrgID,
		Name:        strings.TrimSpace(req.Name),
		Description: req.Description,
		Cloud:       req.Cloud,
		Status:      pb.KeyProviderStatus_Pending,
	}
	row.SetTypes(req.AuthorityTypes)
	cfg := &model.KeyProviderConfig{
		Region:  req.Region,
		KeyRing: req.KeyRing,
	}
	err = checkLocation(row.Cloud, cfg)
	if err != nil {
		return nil, err
	}
	if row.Cloud == pb.KeyProviderCloud_AWS {
		id := make([]byte, externalIDBytes)
		_, err = rand.Read(id)
		if err != nil {
			return nil, errors.WithMessage(err, "unable to make an external ID")
		}
		row.ExternalID = hex.EncodeToString(id)
	}
	err = row.SetConfig(cfg)
	if err != nil {
		return nil, err
	}
	if req.Credentials != nil {
		row, err = o.WithCredentials(ctx, row, req.Credentials)
		if err != nil {
			return nil, err
		}
	}
	err = row.Validate()
	if err != nil {
		return nil, invalidKeyProvider("%s", err.Error())
	}
	return row, nil
}

// WithCredentials returns a copy of the row with other credentials: the ARN of
// a role in its settings, or the secret ones wrapped and bound to the row. The
// form of the credentials is checked (ErrInvalidKeyProvider), and nothing is
// asked of the cloud: Verify does it.
func (o *OrgKeyProviders) WithCredentials(ctx context.Context, row *model.KeyProvider, req *pb.KeyProviderCredentials) (*model.KeyProvider, error) {
	err := o.CheckEnabled()
	if err != nil {
		return nil, err
	}
	cfg, err := row.GetConfig()
	if err != nil {
		return nil, err
	}
	creds, identity, err := o.parseCredentials(row, req)
	if err != nil {
		return nil, err
	}
	res := *row
	res.Credentials = ""
	cfg.RoleARN = ""
	cfg.Identity = identity
	if creds.AWS != nil && creds.AWS.RoleARN != "" {
		cfg.RoleARN = creds.AWS.RoleARN
	} else {
		wrapped, err := dataprotection.ProtectObject(ctx, o.dp, &wrappedCredentials{
			ID:          row.ID.UInt64(),
			OrgID:       row.OrgID.UInt64(),
			Credentials: creds,
		})
		if err != nil {
			return nil, errors.WithMessage(err, "unable to protect the credentials")
		}
		res.Credentials = xdb.NULLString(wrapped)
	}
	err = res.SetConfig(cfg)
	if err != nil {
		return nil, err
	}
	// the crypto provider reads the credentials without a request, and
	// refuses what this package does not know to be wrong
	prov, err := o.open(&res, creds)
	if err != nil {
		if errors.Is(err, cryptoprov.ErrInvalidCredentials) {
			return nil, invalidKeyProvider("%s", err.Error())
		}
		return nil, err
	}
	closeProvider(&res, prov)
	return &res, nil
}

// wrappedCredentials is the document of key_provider.credentials. The IDs
// bind it to its row: the credentials of one org, copied to the row of
// another in the DB, are refused.
type wrappedCredentials struct {
	ID          uint64                  `json:"id"`
	OrgID       uint64                  `json:"org_id"`
	Credentials *cryptoprov.Credentials `json:"credentials"`
}

// credentials returns the credentials of the row
func (o *OrgKeyProviders) credentials(ctx context.Context, row *model.KeyProvider) (*cryptoprov.Credentials, error) {
	cfg, err := row.GetConfig()
	if err != nil {
		return nil, err
	}
	if cfg.RoleARN != "" {
		return roleCredentials(cfg.RoleARN, row.ExternalID), nil
	}
	if row.Credentials == "" {
		return nil, errors.WithMessage(ErrInvalidKeyProvider, "the key provider has no credentials")
	}
	wrapped := new(wrappedCredentials)
	err = dataprotection.UnprotectObject(ctx, o.dp, row.Credentials.String(), wrapped)
	if err != nil {
		return nil, errors.WithMessagef(err, "unable to unprotect the credentials of key provider %s", idString(row.ID))
	}
	if wrapped.ID != row.ID.UInt64() || wrapped.OrgID != row.OrgID.UInt64() || wrapped.Credentials == nil {
		return nil, errors.Errorf("the credentials of key provider %s are of another one", idString(row.ID))
	}
	return wrapped.Credentials, nil
}

// roleCredentials are those of a role the process assumes
func roleCredentials(arn, externalID string) *cryptoprov.Credentials {
	return &cryptoprov.Credentials{
		AWS: &cryptoprov.AWSCredentials{
			RoleARN:    arn,
			ExternalID: externalID,
		},
	}
}

// parseCredentials checks that the request has the credentials of one form,
// of the cloud of the row, and returns them with the public name of what they
// sign in as. No error has a secret.
func (o *OrgKeyProviders) parseCredentials(row *model.KeyProvider, req *pb.KeyProviderCredentials) (*cryptoprov.Credentials, string, error) {
	if req == nil {
		return nil, "", invalidKeyProvider("credentials are required")
	}
	for _, val := range []string{req.RoleARN, req.AccessKeyID, req.SecretAccessKey, req.ServiceAccountKey} {
		if len(val) > maxCredentialLen {
			return nil, "", invalidKeyProvider("the credentials are too long")
		}
	}
	hasRole := req.RoleARN != ""
	hasAccessKey := req.AccessKeyID != "" || req.SecretAccessKey != ""
	hasAccountKey := req.ServiceAccountKey != ""
	switch row.Cloud {
	case pb.KeyProviderCloud_AWS:
		if hasAccountKey || hasRole == hasAccessKey {
			return nil, "", invalidKeyProvider("an AWS provider takes a role or an access key, one of them")
		}
		if hasRole {
			if o.cfg.AWSPrincipal == "" {
				return nil, "", invalidKeyProvider("the server takes no role: use an access key")
			}
			if !awsRoleRE.MatchString(req.RoleARN) {
				return nil, "", invalidKeyProvider("invalid ARN of a role")
			}
			return roleCredentials(req.RoleARN, row.ExternalID), req.RoleARN, nil
		}
		if strings.HasPrefix(req.AccessKeyID, temporaryKeyPrefix) {
			return nil, "", invalidKeyProvider("a temporary access key is not renewed: use the key of an IAM user, or a role")
		}
		if !awsKeyIDRE.MatchString(req.AccessKeyID) || req.SecretAccessKey == "" {
			return nil, "", invalidKeyProvider("an access key needs its ID and its secret")
		}
		return &cryptoprov.Credentials{
			AWS: &cryptoprov.AWSCredentials{
				AccessKeyID:     req.AccessKeyID,
				SecretAccessKey: req.SecretAccessKey,
			},
		}, req.AccessKeyID, nil
	case pb.KeyProviderCloud_GCP:
		if hasRole || hasAccessKey || !hasAccountKey {
			return nil, "", invalidKeyProvider("a Google Cloud provider takes the key of a service account")
		}
		var key struct {
			ClientEmail string `json:"client_email"`
		}
		err := json.Unmarshal([]byte(req.ServiceAccountKey), &key)
		if err != nil || key.ClientEmail == "" {
			// the error of the decoder can quote the key
			return nil, "", invalidKeyProvider("the service account key is not a JSON key file")
		}
		return &cryptoprov.Credentials{
			GCP: &cryptoprov.GCPCredentials{
				ServiceAccountKey: req.ServiceAccountKey,
			},
		}, key.ClientEmail, nil
	}
	return nil, "", invalidKeyProvider("invalid cloud")
}

// checkLocation checks the region or the key ring of the cloud. The value
// ends in the attributes of a token configuration, where a comma would add
// another one, such as an endpoint that gets the credentials.
func checkLocation(cloud pb.KeyProviderCloud_Enum, cfg *model.KeyProviderConfig) error {
	switch cloud {
	case pb.KeyProviderCloud_AWS:
		if cfg.KeyRing != "" {
			return invalidKeyProvider("an AWS provider has a region, not a key ring")
		}
		if !awsRegionRE.MatchString(cfg.Region) {
			return invalidKeyProvider("invalid region")
		}
	case pb.KeyProviderCloud_GCP:
		if cfg.Region != "" {
			return invalidKeyProvider("a Google Cloud provider has a key ring, not a region")
		}
		if !gcpKeyRingRE.MatchString(cfg.KeyRing) {
			return invalidKeyProvider("invalid key ring: projects/{project}/locations/{location}/keyRings/{ring} is expected")
		}
	default:
		return invalidKeyProvider("invalid cloud")
	}
	return nil
}

// invalidKeyProvider returns an ErrInvalidKeyProvider with the reason
func invalidKeyProvider(format string, args ...any) error {
	return errors.WithMessagef(ErrInvalidKeyProvider, format, args...)
}

// keyURINames returns the manufacturer and the model of the keys of the row
func keyURINames(row *model.KeyProvider) (string, string) {
	manufacturer := awskmscrypto.ProviderName
	if row.Cloud == pb.KeyProviderCloud_GCP {
		manufacturer = gcpkmscrypto.ProviderName
	}
	return manufacturer, orgProviderModelPrefix + idString(row.ID)
}

// tokenConfig returns the configuration of the crypto provider of the row.
// The location is checked again: the row may not be the one that was
// registered.
func (o *OrgKeyProviders) tokenConfig(row *model.KeyProvider) (cryptoprov.TokenConfig, error) {
	cfg, err := row.GetConfig()
	if err != nil {
		return nil, err
	}
	err = checkLocation(row.Cloud, cfg)
	if err != nil {
		return nil, err
	}
	attributes := attrKeyring + cfg.KeyRing
	if row.Cloud == pb.KeyProviderCloud_AWS {
		attributes = attrRegion + cfg.Region
		if o.cfg.AWSEndpoint != "" {
			attributes += attrEndpoint + o.cfg.AWSEndpoint
		}
	}
	manufacturer, mod := keyURINames(row)
	data, err := json.Marshal(map[string]string{
		"Manufacturer": manufacturer,
		"Model":        mod,
		"Attributes":   attributes,
	})
	if err != nil {
		return nil, errors.WithMessage(err, "unable to encode the token configuration")
	}
	return cryptoprov.ParseTokenConfig(tokenConfigName, data)
}

// open returns a crypto provider of the row with the credentials; it makes no
// request
func (o *OrgKeyProviders) open(row *model.KeyProvider, creds *cryptoprov.Credentials) (cryptoprov.Provider, error) {
	cfg, err := o.tokenConfig(row)
	if err != nil {
		return nil, err
	}
	prov, err := o.cfg.Load(cfg, creds)
	if err != nil {
		return nil, errors.WithMessagef(err, "unable to load key provider %s", idString(row.ID))
	}
	return prov, nil
}

// Verify checks the credentials of the row against its cloud account: the AWS
// account is the one of the first verification, a role is assumed with its
// external ID and with no other, one key is listed, and the key of the issuer,
// when there is one, is the one of its certificate. It returns the copy of the
// row to store, with the account. A refusal is ErrKeyProviderAccess with a
// reason for the org; the answer of the cloud is logged.
func (o *OrgKeyProviders) Verify(ctx context.Context, row *model.KeyProvider, issuer *model.Issuer) (*model.KeyProvider, error) {
	err := o.CheckEnabled()
	if err != nil {
		return nil, err
	}
	creds, err := o.credentials(ctx, row)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()

	refused := func(reason string, err error) (*model.KeyProvider, error) {
		logger.ContextKV(ctx, xlog.WARNING,
			"reason", "key_provider_refused",
			"key_provider_id", idString(row.ID),
			"org_id", idString(row.OrgID),
			"err", err.Error())
		return nil, errors.WithMessage(ErrKeyProviderAccess, reason)
	}
	verified := *row
	if creds.AWS != nil {
		// before the account gets a request: a provider without an issuer
		// has nothing else that tells its account from another one
		cfg, err := row.GetConfig()
		if err != nil {
			return nil, err
		}
		account, err := o.accountOf(ctx, cfg.Region, creds.AWS)
		if err != nil {
			return refused("the account of the access key cannot be read ("+cloudCode(err)+")", err)
		}
		if cfg.Account != "" && cfg.Account != account {
			return refused("the AWS account is not the one of the key provider: register another provider for it",
				errors.Errorf("the account is %s, not %s", account, cfg.Account))
		}
		cfg.Account = account
		err = verified.SetConfig(cfg)
		if err != nil {
			return nil, err
		}
	}
	if creds.AWS != nil && creds.AWS.RoleARN != "" {
		if o.cfg.AWSPrincipal == "" {
			return nil, invalidKeyProvider("the server takes no role: use an access key")
		}
		cfg, err := o.tokenConfig(row)
		if err != nil {
			return nil, err
		}
		result, err := o.checkRole(ctx, cfg, creds.AWS)
		switch result {
		case pb.KeyProviderCheck_Passed:
		case pb.KeyProviderCheck_Open:
			return refused("the trust policy of the role must require the external ID", err)
		case pb.KeyProviderCheck_Denied:
			return refused("the role cannot be assumed: check its ARN and its trust policy", err)
		default:
			return refused("the role could not be checked ("+cloudCode(err)+"): try again", err)
		}
	}
	prov, err := o.open(row, creds)
	if err != nil {
		return nil, err
	}
	defer closeProvider(row, prov)
	km, ok := prov.(cryptoprov.KeyManager)
	if !ok {
		return nil, errors.Errorf("key provider %s does not list keys", idString(row.ID))
	}
	_, err = km.ListKeys(ctx, &cryptoprov.ListKeysRequest{PageSize: 1})
	if err != nil {
		return refused("the keys of the account cannot be listed ("+cloudCode(err)+")", err)
	}
	if issuer == nil {
		return &verified, nil
	}
	pub, err := issuerPublicKey(issuer)
	if err != nil {
		return nil, err
	}
	signer, err := cryptoprov.NewSignerFrom(ctx, prov, issuer.KeyID)
	if err != nil {
		return refused("the key of issuer "+issuer.Label+" cannot be read ("+cloudCode(err)+")", err)
	}
	if !PublicKeysEqual(signer.Public(), pub) {
		return refused("the key of issuer "+issuer.Label+" is another one in the account",
			errors.New("the public key does not match"))
	}
	return &verified, nil
}

// checkRole asks AWS whether the role is assumed with its external ID and with
// no other. Passed comes without an error, and any other result with the
// cause: Unknown is no answer about the role, such as a timeout.
func (o *OrgKeyProviders) checkRole(ctx context.Context, cfg cryptoprov.TokenConfig, creds *cryptoprov.AWSCredentials) (pb.KeyProviderCheck_Enum, error) {
	err := o.cfg.CheckRole(ctx, cfg, creds)
	switch {
	case err == nil:
		return pb.KeyProviderCheck_Passed, nil
	case errors.Is(err, awskmscrypto.ErrExternalIDNotRequired):
		return pb.KeyProviderCheck_Open, err
	case errors.Is(err, awskmscrypto.ErrRoleDenied):
		return pb.KeyProviderCheck_Denied, err
	}
	return pb.KeyProviderCheck_Unknown, err
}

// issuerPublicKey returns the public key of an issuer: of its certificate, or
// of the request of a Pending one
func issuerPublicKey(m *model.Issuer) (crypto.PublicKey, error) {
	if m.Pem == "" {
		req, err := csr.ParsePEM([]byte(m.CsrPem))
		if err != nil {
			return nil, errors.WithMessagef(err, "invalid request of issuer %s", idString(m.ID))
		}
		return req.PublicKey, nil
	}
	crt, err := certutil.ParseFromPEM([]byte(m.Pem))
	if err != nil {
		return nil, errors.WithMessagef(err, "invalid certificate of issuer %s", idString(m.ID))
	}
	return crt.PublicKey, nil
}

// noCloudCode is the code of an error that is not an answer of the cloud
const noCloudCode = "no answer"

// cloudCode returns the code of the answer of a cloud, which tells the org
// what to fix. The message of the answer is not returned: it can name what is
// of the deployment.
func cloudCode(err error) string {
	var aws interface{ ErrorCode() string }
	if errors.As(err, &aws) && aws.ErrorCode() != "" {
		return aws.ErrorCode()
	}
	var gcp interface{ GRPCStatus() *status.Status }
	if errors.As(err, &gcp) && gcp.GRPCStatus() != nil {
		return gcp.GRPCStatus().Code().String()
	}
	if errors.Is(err, cryptoprov.ErrKeyNotFound) {
		return "not found"
	}
	return noCloudCode
}

// Pb returns the API message of the row, with the trust policy to install on
// a role and the attributes of the URI of a key. It has no secret.
func (o *OrgKeyProviders) Pb(row *model.KeyProvider) (*pb.OrgKeyProvider, error) {
	res, err := row.Pb()
	if err != nil {
		return nil, err
	}
	res.Manufacturer, res.Model = keyURINames(row)
	if o != nil && o.cfg.AWSPrincipal != "" && row.ExternalID != "" {
		res.TrustPolicy, err = trustPolicy(o.cfg.AWSPrincipal, row.ExternalID)
		if err != nil {
			return nil, err
		}
	}
	return res, nil
}

// trustPolicyDocument is the trust policy of an IAM role
type trustPolicyDocument struct {
	Version   string
	Statement []trustPolicyStatement
}

// trustPolicyStatement lets the principal assume the role with the external ID
type trustPolicyStatement struct {
	Effect    string
	Principal map[string]string
	Action    string
	Condition map[string]map[string]string
}

// trustPolicy returns the trust policy of a role that the principal assumes
// with the external ID, and with no other
func trustPolicy(principal, externalID string) (string, error) {
	doc := &trustPolicyDocument{
		Version: "2012-10-17",
		Statement: []trustPolicyStatement{
			{
				Effect: "Allow",
				Principal: map[string]string{
					"AWS": principal,
				},
				Action: "sts:AssumeRole",
				Condition: map[string]map[string]string{
					"StringEquals": {
						"sts:ExternalId": externalID,
					},
				},
			},
		},
	}
	js, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", errors.WithMessage(err, "unable to encode the trust policy")
	}
	return string(js), nil
}
