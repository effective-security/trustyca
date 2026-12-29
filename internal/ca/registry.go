package ca

import (
	"bytes"
	"cmp"
	"context"
	"crypto"
	"crypto/ecdsa"
	"crypto/elliptic"
	"crypto/rand"
	"crypto/x509"
	"crypto/x509/pkix"
	"encoding/hex"
	"encoding/pem"
	"math/big"
	"slices"
	"strconv"
	"sync"
	"sync/atomic"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/authority"
	"github.com/effective-security/xpki/v2/certutil"
)

var logger = xlog.NewPackageLogger("github.com/effective-security/trustyca/internal", "ca")

const (
	// DefaultCacheTTL bounds the staleness of the cached issuers and
	// profiles when the configuration sets none: a change made by another
	// instance is visible within five minutes (DESIGN.md section 5.1)
	DefaultCacheTTL = 5 * time.Minute
	// DefaultCacheSize is the number of issuers kept in memory when the
	// configuration sets none
	DefaultCacheSize = 1000

	// labelCacheFactor sizes the label and profile caches relative to the
	// issuer cache: an issuer is reached from several scopes and profiles
	labelCacheFactor = 4

	// buildFailureTTL is the time for which the registry remembers that the
	// build of an issuer failed, and answers its lookups with that failure:
	// short, since nothing tells the registry of what ends such a failure
	// outside the DB, as a key provider that answers again
	buildFailureTTL = 10 * time.Second
)

// Options configure a Registry
type Options struct {
	// TTL bounds the staleness of the cached issuers and profiles; a change
	// made by another instance is visible after it. Zero is DefaultCacheTTL.
	TTL time.Duration
	// Size is the number of issuers kept in memory; the least recently used
	// is evicted first. Zero is DefaultCacheSize.
	Size int
	// Catalog is the profile catalog of the deployment; nil is an empty one
	Catalog *Catalog
	// IssuerURLs are the public addresses of the issuers of the deployment;
	// nil configures none and accepts every address
	IssuerURLs *IssuerURLs
}

// Registry resolves the issuer and the profile that serve a tenant request
// and keeps the built authority issuers in memory.
//
// Every lookup names its tenant scope: a label resolves in the project, then
// in the org, never in another org (DESIGN.md section 6), and the DB finds
// rows by exact scope; a lookup without an org finds nothing. The built issuers are cached by row
// ID, which is unique across orgs, so equal labels of different orgs or
// projects never collide; the resolutions of a scope and label are cached
// under the requested scope. Both caches are bounded by size and TTL, and a
// mutation made through this instance invalidates its entries at once
// (InvalidateIssuer, InvalidateProfile); a mutation made by another instance
// is visible after the TTL. Resolutions that fail are not cached.
//
// The resolution of a label in memory may be older than a change of another
// instance while the issuer that it names is in memory with a later row,
// which the CRL publisher listed, or is not in memory any more. A sign
// request by a label is not refused on such a resolution: when the issuer of
// a resolution from memory does not sign any more (ErrIssuerNotActive), or
// is not built, the resolution is dropped and the label is read from the DB,
// once, and the request gets what the DB names (entryByLabel): the renewal
// that has the label now, or the refusal of the row that the DB has. A
// request that names its issuer by ID gets the answer of that issuer.
//
// A profile that signs certificates reaches an issuer in memory by its
// version: a request resolves the label and registers the row on the issuer
// under a name of that version (addProfile). The profile of the delegated
// OCSP responder does not: the issuer gets it when it is built and issues
// the certificate of its responder with it on its own, with no request that
// resolves a label. So InvalidateProfile also retires the issuers in memory
// that name the label as their responder in the scope of the change, and
// they are built again by the next lookup, with the profile the DB has then.
// It drops the rows that are in memory under a label with them: the rows of
// the issuers it retires, and the rows whose settings name the label as
// their responder in that scope, whether their issuer is in memory or not.
// The next request that names such a label reads the row again, so it does
// not build an issuer from settings that name a profile the issuer no longer
// has. An instance that did not make the change keeps the former definition
// until the TTL, as for every other change.
//
// A retired issuer, of a responder profile that changed or of a key provider
// that was replaced, is built again from the newer of two rows: the one it
// was built from and the one the lookup has. So a lookup with an older row,
// from the resolution of a label that is older than a change of another
// instance, does not replace it with an issuer of the older settings.
//
// The registry keeps only what it read itself. A caller that has the row of
// an issuer (Issuer, ResolveRequest.Issuer) may have read it before a
// mutation, and the registry cannot tell: the row says which issuer the
// caller means and which version of it the caller knows. An issuer in memory
// that is not older serves; otherwise the registry reads the row by its ID
// and builds the issuer from what it read (entryOf). The CRL publisher, which
// is of this package, lists the rows of a page itself after it took the
// generations, and its issuers are built from those rows while no
// invalidation of their org ended since; after one, the publisher lists a
// page again from the issuer that it is at, as it lists any page, under
// generations that it takes anew, and only a row at which it did so several
// times is read as the row of a caller is (issuerListed,
// CrlPublisher.PublishCrls).
//
// Whatever a lookup returns passed the same checks, wherever it came from:
// memory, the build that another request shared, or its own build from a row
// that the lookup, its caller or the registry read.
//
//   - The status of the row that the issuer was built from allows the use of
//     the lookup (use): Active to sign, Active or Archived to publish a CRL
//     or to answer an OCSP request. The row of the caller, the row that is
//     read and the row of the issuer that is returned are each checked, and
//     no issuer is built from a row with another status (ErrIssuerNotActive):
//     memory holds issuers of Active and Archived rows only.
//   - An issuer answers the row of a caller only when both are of one org
//     and one project (sameTenant), in memory as in the DB; otherwise the
//     issuer is not found. A lookup by a label is of its scope by the key of
//     the label, and a lookup by a key identifier or a hash is of no tenant.
//   - It is not retired (outdated) and not older than the row of the lookup
//     (serves).
//   - It is not older than the TTL: only memory holds an issuer from one
//     request to the next. A shared build holds one that memory does not
//     have, and only for the requests that asked before the invalidation
//     ended that kept it out of memory.
//   - It is kept only under the generation of what it was built from, which
//     is the rule below.
//
// Once an invalidation has returned, nothing that a lookup got before it
// ended is put into memory: no resolution of a label, of an issuer or of a
// profile, and no built issuer. So a lookup that begins afterwards, by a
// label, a row, a key identifier or a hash, answers with what the DB had
// after the mutation. A lookup that was on its way still returns what it got
// or built to its caller, a request that ran beside the mutation. That is
// the rule of the generations (gens), and this is what makes it hold:
//
//   - Every org has a generation: the number of the invalidations of the org
//     that ended. InvalidateIssuer and InvalidateProfile raise the one of
//     their org, Purge and Close every one. They do it under mu and as
//     their last step under it: after they removed from memory what the
//     mutation superseded (the built issuer of the row and the resolutions
//     of its label; the resolutions of the label of the profile and the rows
//     that name it as their responder) and retired the issuers in memory
//     that were built with it (those with the profile as their responder).
//   - A lookup takes the generation of the org, without mu, before it gets
//     what it will put into memory or build an issuer from: FindIssuer and
//     readProfile before they read the DB (generation); Resolve before the
//     label of the issuer is looked up, in memory or in the DB, and entryOf
//     before it reads the row of an ID (reading); IssuerBySKID, which learns
//     the org from the row, and the CRL publisher, which lists the issuers
//     of a page, take the number of the last invalidation of any org before
//     they read (readAll), and with the org of a row the generation that
//     this org had then (at). What the build of an issuer gets comes after
//     that: the profile of its responder, and the row of a retired issuer
//     in memory.
//   - A resolution and a built issuer are added under mu, and only while the
//     generation is the one that was taken (keep, keepIssuer).
//
// So an addition and an invalidation are in one order, the one of mu. What
// was added before an invalidation is in memory when the invalidation looks,
// and is removed or retired when the mutation superseded it. What comes
// after it finds another generation and is not added, unless its lookup took
// the generation after the invalidation: that lookup got everything
// afterwards, from the DB, where the mutation was committed before it was
// invalidated, or from memory, which had nothing older by this rule. Each
// org has a generation of its own (generations), so an invalidation of one
// org costs the lookups of another nothing.
//
// Two things raise no generation. A built issuer holds the key provider of
// its org and asks it at every use whether it was replaced or forgotten
// (outdated), and a provider that a lookup loaded beside such a change is
// retired from the start (OrgKeyProviders.load): the issuer is built again
// whenever it was added. And the TTL and the size remove what is in memory
// and say nothing of the DB: they bound how long a change of another
// instance, which nothing invalidates here, stays unseen.
//
// One issuer is built by one request at a time (builds). An issuer that is
// kept is in memory, and that is where the requests that waited find it, for
// as long as memory has it: when it expired or was removed meanwhile, the
// next of them builds again. An issuer that is not kept is held by the build
// for the requests that wait: they take it when their generation is not newer
// than the one of the build, since they asked before the invalidation ended
// that kept it out of memory. A request that asked later builds again, so
// nothing outlives that invalidation. A request waits for its turn only as
// long as its context lasts, and builds nothing once it has ended. An issuer
// that is not kept changes nothing in memory: a retired issuer of its row
// stays there, since only an issuer in memory says which row a hash of an
// OCSP request names.
//
// A build that fails is remembered for buildFailureTTL, for the row it was of
// (failures): the requests that waited for it and the lookups that follow get
// that failure, and neither the key provider nor the profile of a responder
// is asked again for each of them. The row of a caller is still read, by its
// ID: what the DB has decides first, so an issuer that was archived,
// destroyed or deleted since is answered as without a failure. A later
// version of the row is built, and so is the row once a key provider of its
// org was replaced or forgotten (OrgKeyProviders.Refresh, Forget): the
// failure may have been the one of that provider. The failure is added as an
// issuer is, only under the generation that was taken, and the invalidations
// forget it: of the issuer, and of any profile of its org, which may be the
// one of its responder. A build that fails for a request whose context has
// ended, or beside Close, is the failure of that request alone: nothing is
// remembered, and the next request builds for itself.
//
// Close ends the registry: it stops the caches, which each run a goroutine,
// drops what they hold and closes the key providers of the orgs that its
// lookups loaded. A closed registry resolves nothing: its lookups return
// ErrRegistryClosed. The owner of the registry closes it when nothing uses it
// any more; Close waits for no lookup and for no signature.
//
// A Registry is safe for concurrent use.
type Registry struct {
	db   db.CaReadonlyDb
	keys *Keys
	// catalog is the profile catalog of the deployment; it does not change
	catalog *Catalog
	// urls are the public addresses of the issuers; they do not change
	urls *IssuerURLs

	// issuers caches the built issuers by row ID
	issuers *ttlCache[uint64, *issuerEntry]
	// issuerLabels caches the row a scope and label resolve to, under the
	// requested scope: a project key may hold the org-wide row
	issuerLabels *ttlCache[scopeKey, *model.Issuer]
	// profiles caches the profile a scope and label resolve to
	profiles *ttlCache[scopeKey, *model.CertificateProfile]
	// failures are the builds that failed, by row ID, each for
	// buildFailureTTL
	failures *ttlCache[uint64, *buildFailure]
	// builds are the builds of the issuers that requests run or wait for, by
	// row ID: one request builds an issuer at a time, so a burst of cold
	// requests loads its key once. buildsMu guards the map and the number of
	// the requests of each build. It is the last lock in every order:
	// nothing is locked under it, and nothing is called but the seam.
	builds   map[uint64]*issuerBuild
	buildsMu sync.Mutex
	// joined is a seam of the tests, nil otherwise: it is told, under
	// buildsMu, of every request that joins a build, with the number of the
	// requests of that build. It does not call the registry.
	joined func(id uint64, requests int)
	// listed is a seam of the tests, nil otherwise: issuerListed calls it,
	// with no lock, once it found the generation of a page unchanged and
	// before it does anything with the row
	listed func()

	// gens are the generations of the orgs: an invalidation raises the one
	// of its org, and a lookup that got a resolution or the row of an issuer
	// under another one keeps neither the resolution nor the issuer it
	// builds
	gens generations
	// mu makes an invalidation (invalidate, Purge, Close) and the comparison
	// of the generation with the addition of a resolution or of a built
	// issuer (keep, keepIssuer) exclude each other. It is not held over a
	// read of the DB or over a build, and a lookup that is served from
	// memory does not take it.
	mu sync.Mutex

	// closed is set by Close, under mu: the lookups then fail, and the
	// caches keep nothing
	closed atomic.Bool
	// closing runs Close once, and closeErr is what it returned
	closing  sync.Once
	closeErr error
}

// scopeKey is the exact tenant scope and label of a cached resolution
type scopeKey struct {
	orgID     uint64
	projectID uint64
	label     string
}

// issuerEntry is a built issuer with the row it was built from and the
// profiles bound to any issuer that the row allows
type issuerEntry struct {
	row     *model.Issuer
	issuer  *authority.Issuer
	allowed []string
	// provider is the key provider of the org that has the key; nil for a
	// provider of the deployment
	provider *KeyProvider
	// responder is the label of the profile of the delegated OCSP responder
	// that the settings of the row name and the issuer was built with; empty
	// for an issuer without one
	responder string
	// responderChanged is set by InvalidateProfile when what that label
	// resolves to in the scope of the issuer may have changed: the issuer
	// has the former definition and is built again
	responderChanged atomic.Bool
}

// issuerBuild is the turn of the requests for an issuer that memory does not
// serve: the one that has the turn builds, the others wait for it. It lives
// from the first of those requests to the last, in Registry.builds.
type issuerBuild struct {
	// turn holds one value while a request has the turn: the one that
	// builds, or that takes what was built. A request waits for it together
	// with its context (take), and the one that gives it back wakes one of
	// the requests that wait.
	turn chan struct{}
	// requests is the number of the requests that have the turn or wait for
	// it; Registry.buildsMu guards it
	requests int
	// last is the issuer that was built last when it was not kept in
	// memory, and at is the generation of the request that built it: the
	// requests that wait and asked under a generation that at covers take
	// it, and no other request finds it. It is nil before the first build
	// and after a build that was kept: memory has that issuer, and is the
	// one place that says for how long. The request that has the turn reads
	// and writes both.
	last *issuerEntry
	at   reading
}

// take waits for the turn of the build, for as long as the context lasts:
// the error is the one of a request that ended first, and has no turn
func (b *issuerBuild) take(ctx context.Context) error {
	select {
	case b.turn <- struct{}{}:
		return nil
	case <-ctx.Done():
		return requestEnded(ctx)
	}
}

// requestEnded returns the error of a lookup whose request ended before its
// issuer was built: the error of the context
func requestEnded(ctx context.Context) error {
	return errors.WithMessage(ctx.Err(), "the request ended before its issuer was built")
}

// buildFailure is the failure of the build of an issuer, as the registry
// remembers it: the row that was built, which says for which version of the
// issuer it stands, and the error of the build
type buildFailure struct {
	row *model.Issuer
	err error
	// providers is the generation of the key providers of the org of the
	// row before the build (providersGeneration): the failure may be the
	// one of a provider that was replaced or forgotten since
	providers uint64
}

// reading is the generation of an org at the moment a lookup took it: before
// the lookup got the row that an issuer is built from. Only the registry
// makes one.
type reading struct {
	// orgID is the org
	orgID uint64
	// gen is the value its generation had
	gen uint64
	// superseded is set when an invalidation of the org had ended before
	// the org was known (Registry.at): gen is then a value that the
	// generation of that moment was not above. Nothing that was got under
	// such a reading is kept, and an issuer built under it serves no
	// request that waited.
	superseded bool
}

// readings is the moment a lookup took the generations of every org, for a
// lookup that learns the org from the row it reads: the number of the last
// invalidation of any org then (generations.sequence)
type readings struct {
	seq uint64
}

// use is what a lookup wants an issuer for. It is the rule of the statuses,
// in one place (allows): an issuer is built from a row, and a built one is
// returned, only when the status of its row allows the use. A Pending, a
// Destroyed or an External row is refused before its key is loaded, whoever
// read it, so no issuer of one is in memory.
type use uint8

const (
	// toSign is the use of a sign request (Resolve): only an Active issuer
	// signs certificates
	toSign use = iota + 1
	// toAnswer is the use of the CRL publisher (Issuer, issuerListed) and of
	// the OCSP responses (IssuerBySKID and the lookups by a hash): an Active
	// issuer, or an Archived one, which signs no certificate and still
	// answers for the ones it issued. They are the CrlStatuses.
	toAnswer
)

// allows reports whether a row with the status gives an issuer for the use.
// The zero use allows nothing.
func (to use) allows(status pb.IssuerStatus_Enum) bool {
	switch status {
	case pb.IssuerStatus_Active:
		return to == toSign || to == toAnswer
	case pb.IssuerStatus_Archived:
		return to == toAnswer
	default:
		return false
	}
}

// ResolveRequest names the issuer and the profile of a sign request
type ResolveRequest struct {
	// OrgID is the org of the request; required
	OrgID xdb.ID
	// ProjectID is the project of the request; zero is the org scope
	ProjectID xdb.ID
	// Profile is the label of the profile; required
	Profile string
	// IssuerLabel selects the issuer when the profile binds to any issuer;
	// otherwise it must be empty or the profile's issuer
	IssuerLabel string
	// Issuer is the row of the signing issuer, for a request that names it by
	// ID. Its label is not looked up: another issuer may have taken it.
	// IssuerLabel is ignored. The row says which issuer the caller means and
	// which version of it the caller read: when no issuer in memory serves
	// it, the registry reads the row by its ID and signs with the issuer of
	// what it read. The row is of the org of the request, and of its project
	// or of none, as the issuer that a label resolves to is.
	Issuer *model.Issuer
}

// Resolution is the issuer and the profile that sign a request
type Resolution struct {
	// Issuer signs with the key of Row
	Issuer *authority.Issuer
	// Row is the issuer row that Issuer was built from, as the registry read
	// it: a later version than the request passed when the issuer changed
	Row *model.Issuer
	// ProfileRow is the profile row the request resolved to
	ProfileRow *model.CertificateProfile
	// Profile is the authority profile of ProfileRow
	Profile *authority.CertProfile
	// ProfileName is the name Profile is registered under in Issuer; a
	// csr.SignRequest names it in Profile
	ProfileName string
}

// NewRegistry returns a registry over the CA tables and the key management.
// Its caches each run a goroutine until Close.
func NewRegistry(caDb db.CaReadonlyDb, keys *Keys, opts Options) *Registry {
	ttl := cmp.Or(opts.TTL, DefaultCacheTTL)
	size := cmp.Or(opts.Size, DefaultCacheSize)
	return &Registry{
		db:           caDb,
		keys:         keys,
		catalog:      opts.Catalog,
		urls:         opts.IssuerURLs,
		issuers:      newTTLCache[uint64, *issuerEntry](size, nil, ttl),
		issuerLabels: newTTLCache[scopeKey, *model.Issuer](size*labelCacheFactor, nil, ttl),
		profiles:     newTTLCache[scopeKey, *model.CertificateProfile](size*labelCacheFactor, nil, ttl),
		failures:     newTTLCache[uint64, *buildFailure](size, nil, buildFailureTTL),
		builds:       map[uint64]*issuerBuild{},
	}
}

// Close stops the caches of the registry and drops the issuers and the
// resolutions they hold, then closes the key providers of the orgs of its
// Keys (OrgKeyProviders.Close): the lookups of the registry loaded them, and
// the issuers that were built with them are dropped first. It raises every
// generation, as Purge does, so a lookup that read a label before adds no
// resolution afterwards, and a closed cache keeps no issuer that a lookup
// builds afterwards.
//
// The key providers of the deployment are not closed: the registry was given
// them, and what loaded them closes them, after the registry.
//
// Close stops no request and waits for none. The owner closes the registry
// when its users are stopped: a lookup that begins afterwards fails with
// ErrRegistryClosed, one that is on its way returns that or what it found, and
// a caller that still holds an issuer signs with it until the provider of its
// key is closed, which answers with its own error then.
//
// Close does wait for the key providers of the orgs to close, each of which
// waits for its own operations in flight, and for those that a lookup is
// loading, and for a limit only (OrgKeyProvidersConfig.CloseTimeout): a
// provider that has not closed or is not loaded by then is left behind, and
// is in the error (ErrCloseTimeout). It takes no lock that a build of an
// issuer or a load of a key provider holds.
//
// It returns the errors of the key providers of the orgs that did not close.
// Later and concurrent calls wait for the first one and return what it
// returned.
func (r *Registry) Close() error {
	r.closing.Do(func() {
		r.mu.Lock()
		r.closed.Store(true)
		r.issuers.Close()
		r.issuerLabels.Close()
		r.profiles.Close()
		r.failures.Close()
		r.gens.raiseAll()
		r.mu.Unlock()
		r.closeErr = r.keys.OrgProviders().Close()
	})
	return r.closeErr
}

// check returns ErrRegistryClosed after Close
func (r *Registry) check() error {
	if r.closed.Load() {
		return errors.WithStack(ErrRegistryClosed)
	}
	return nil
}

// Keys returns the key management of the registry
func (r *Registry) Keys() *Keys {
	return r.keys
}

// Catalog returns the profile catalog of the deployment: the templates the
// orgs copy their profiles from. The registry resolves no template: a
// request signs with a profile of its org only. A registry without a
// catalog returns nil, which is an empty catalog.
func (r *Registry) Catalog() *Catalog {
	return r.catalog
}

// IssuerURLs returns the public addresses of the issuers of the
// deployment: the URL templates the settings of an issuer may name and the
// ones to offer first. A registry without them returns nil, which
// configures no address and accepts any.
func (r *Registry) IssuerURLs() *IssuerURLs {
	return r.urls
}

// Resolve returns the issuer and the profile of a sign request: the profile
// of the scope, the issuer it binds to (or the requested one, when the
// profile binds to any issuer that allows it), which must be Active, with
// the profile registered on the issuer. A request with the row of its issuer
// signs with that issuer, not with the one its label resolves to: with the
// one in memory, or with the one of the row that the registry reads by its
// ID (entryOf). A row of another org than the request, or of another project,
// is ErrIssuerNotFound. The row of the resolution is the one the issuer was
// built from, which may be a later version than the lookup or its caller
// had, and it is Active too (toSign). A label whose resolution in memory
// names an issuer that does not sign any more is read from the DB again,
// once, before the request is refused (entryByLabel).
func (r *Registry) Resolve(ctx context.Context, req *ResolveRequest) (*Resolution, error) {
	if req == nil || req.Profile == "" {
		return nil, errors.New("profile is required")
	}
	profile, err := r.FindProfile(ctx, req.OrgID, req.ProjectID, req.Profile)
	if err != nil {
		return nil, err
	}
	issuerLabel := req.IssuerLabel
	if req.Issuer != nil {
		issuerLabel = req.Issuer.Label
	}
	label := profile.IssuerLabel
	anyIssuer := label == model.AnyIssuerLabel
	switch {
	case anyIssuer && issuerLabel == "":
		return nil, errors.WithStack(ErrIssuerLabelRequired)
	case anyIssuer:
		label = issuerLabel
	case issuerLabel != "" && issuerLabel != label:
		return nil, errors.WithStack(ErrIssuerMismatch)
	}
	var entry *issuerEntry
	if req.Issuer != nil {
		if !signsFor(req.Issuer, req.OrgID.UInt64(), req.ProjectID.UInt64()) {
			return nil, errors.WithStack(ErrIssuerNotFound)
		}
		entry, err = r.entryOf(ctx, req.Issuer, toSign)
	} else {
		entry, err = r.entryByLabel(ctx, req.OrgID, req.ProjectID, label)
	}
	if err != nil {
		return nil, err
	}
	if !profileBinds(profile, entry.row.Label, entry.allowed) {
		return nil, errors.WithStack(ErrProfileNotAllowed)
	}
	name, ap, err := addProfile(entry.issuer, profile)
	if err != nil {
		return nil, err
	}
	return &Resolution{
		Issuer:      entry.issuer,
		Row:         entry.row,
		ProfileRow:  profile,
		Profile:     ap,
		ProfileName: name,
	}, nil
}

// entryByLabel returns the built issuer of the issuer with the label in the
// scope, which must be Active: it signs (toSign). It takes the generation of
// the org before the label is looked up, in memory or in the DB: the issuer
// is built from the row that the label resolves to.
//
// A resolution in memory is as old as its TTL allows, and a change of another
// instance invalidates nothing here: the issuer that it names may have been
// archived and replaced under its label since. The registry learns that from
// elsewhere: the issuer is in memory with its later row, which the CRL
// publisher listed, and does not sign (ErrIssuerNotActive), or it is not in
// memory any more and its build fails, as that of an issuer does whose key
// was destroyed. The request is not answered with that: the resolution is
// dropped (forgetLabel), and the label is read from the DB, once, under a
// generation that is taken before the read, with no lock held. What the DB
// names answers the request: the Active issuer that has the label now, the
// refusal of an issuer that does not sign, or ErrIssuerNotFound for a label
// that names nothing any more. When the DB names the very row that memory
// had, the first answer stands, and nothing is built a second time. That is
// one read of the label for a request that would be refused or would fail,
// and none for a request that memory serves; a resolution that was read from
// the DB by this request is not read again.
func (r *Registry) entryByLabel(ctx context.Context, orgID, projectID xdb.ID, label string) (*issuerEntry, error) {
	key := scopeKey{
		orgID:     orgID.UInt64(),
		projectID: projectID.UInt64(),
		label:     label,
	}
	at := r.reading(key.orgID)
	row, held, err := r.findIssuer(ctx, key)
	if err != nil {
		return nil, err
	}
	e, err := r.entry(ctx, row, at, toSign)
	if err == nil || !held || ctx.Err() != nil || errors.Is(err, ErrRegistryClosed) {
		return e, err
	}
	refused := err
	r.forgetLabel(key, row)
	at = r.reading(key.orgID)
	read, err := r.readIssuer(ctx, key)
	if err != nil {
		return nil, err
	}
	if read.ID.UInt64() == row.ID.UInt64() && !newer(read, row) {
		// the DB names the row that memory had: its answer is the one
		return nil, refused
	}
	return r.entry(ctx, read, at, toSign)
}

// FindProfile returns the active profile with the label of the project, or
// of the org when the project has none; an inactive profile is not found
// and does not fall back to the org
func (r *Registry) FindProfile(ctx context.Context, orgID, projectID xdb.ID, label string) (*model.CertificateProfile, error) {
	err := r.check()
	if err != nil {
		return nil, err
	}
	key := scopeKey{
		orgID:     orgID.UInt64(),
		projectID: projectID.UInt64(),
		label:     label,
	}
	if p, ok := r.profiles.Get(key); ok {
		return p, nil
	}
	return r.readProfile(ctx, key)
}

// readProfile is FindProfile from the DB: what it finds replaces the
// resolution in memory, which may be of a profile that another instance
// changed. When the org invalidated something since the read began, the
// profile is returned and no resolution is left in memory.
func (r *Registry) readProfile(ctx context.Context, key scopeKey) (*model.CertificateProfile, error) {
	gen := r.generation(key.orgID)
	p, err := r.db.FindProfile(ctx, key.orgID, key.projectID, key.label)
	if err != nil && db.IsNotFound(err) && key.projectID != 0 {
		p, err = r.db.FindProfile(ctx, key.orgID, 0, key.label)
	}
	if err != nil {
		if db.IsNotFound(err) {
			r.profiles.Remove(key)
			return nil, errors.WithStack(ErrProfileNotFound)
		}
		return nil, errors.WithMessage(err, "unable to find profile")
	}
	if p.Status != pb.ItemStatus_Active {
		r.profiles.Remove(key)
		return nil, errors.WithStack(ErrProfileNotFound)
	}
	keep(r, gen, r.profiles, key, p)
	return p, nil
}

// FindIssuer returns the issuer with the label of the project, or of the
// org when the project has none, in any lifecycle status: of the issuers that
// share the label the Active one, else the Pending one, else the newest. Only
// an Active issuer is kept in memory under its label, and not one that was
// read while its org invalidated something: it is returned, to a request
// that ran beside the mutation, and the next lookup reads the label again
func (r *Registry) FindIssuer(ctx context.Context, orgID, projectID xdb.ID, label string) (*model.Issuer, error) {
	row, _, err := r.findIssuer(ctx, scopeKey{
		orgID:     orgID.UInt64(),
		projectID: projectID.UInt64(),
		label:     label,
	})
	return row, err
}

// findIssuer returns the issuer that the label of the key resolves to, as
// FindIssuer does, and whether the row is the resolution that memory held:
// one that may be older than a change of another instance. A row that is not
// held was read from the DB by this call.
func (r *Registry) findIssuer(ctx context.Context, key scopeKey) (row *model.Issuer, held bool, err error) {
	err = r.check()
	if err != nil {
		return nil, false, err
	}
	if m, ok := r.issuerLabels.Get(key); ok {
		return m, true, nil
	}
	row, err = r.readIssuer(ctx, key)
	return row, false, err
}

// readIssuer reads the issuer that the label of the key resolves to from the
// DB, in the project and then in the org, under the generation of the org
// that it takes before the read, and keeps an Active one in memory under
// that generation (keep)
func (r *Registry) readIssuer(ctx context.Context, key scopeKey) (*model.Issuer, error) {
	gen := r.generation(key.orgID)
	m, err := r.db.FindIssuer(ctx, key.orgID, key.projectID, key.label)
	if err != nil && db.IsNotFound(err) && key.projectID != 0 {
		m, err = r.db.FindIssuer(ctx, key.orgID, 0, key.label)
	}
	if err != nil {
		if db.IsNotFound(err) {
			return nil, errors.WithStack(ErrIssuerNotFound)
		}
		return nil, errors.WithMessage(err, "unable to find issuer")
	}
	if m.Status == pb.IssuerStatus_Active {
		// any other issuer may be activated, or give its label to an Active
		// one, by another instance: it is read again, so that the label signs
		// from then on
		keep(r, gen, r.issuerLabels, key, m)
	}
	return m, nil
}

// forgetLabel removes the resolution of the label from memory when it is
// still the row: one that a sign request found to name an issuer that does
// not sign any more, or that is not built (entryByLabel). A resolution that
// another lookup read meanwhile stays. It raises no generation: nothing was
// invalidated here, and a lookup that is on its way read the label from the
// DB, as the lookups that follow do.
func (r *Registry) forgetLabel(key scopeKey, row *model.Issuer) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if m, ok := r.issuerLabels.Peek(key); ok && m == row {
		r.issuerLabels.Remove(key)
	}
}

// Issuer returns the authority issuer of the row that the caller read, to
// publish its CRL or to answer for its certificates: the row is Active or
// Archived (toAnswer), or the issuer is ErrIssuerNotActive. It is the one in
// memory when that is not older than the row, kept until the TTL, an eviction
// or an invalidation. Otherwise the registry reads the row by its ID and
// builds the issuer from the certificate, the chain and the key of what it
// read, which is a later version of the row when the issuer changed after
// the caller read it (entryOf). An issuer that was deleted since, or whose
// row is of another org or project than the caller's, is ErrIssuerNotFound,
// and one that is neither Active nor Archived any more, a Destroyed one whose
// key is still in its provider too, is ErrIssuerNotActive and is not built.
func (r *Registry) Issuer(ctx context.Context, row *model.Issuer) (*authority.Issuer, error) {
	entry, err := r.entryOf(ctx, row, toAnswer)
	if err != nil {
		return nil, err
	}
	return entry.issuer, nil
}

// issuerListed returns the authority issuer of a row of a list that a caller
// of this package read from the DB after it took the generations all
// (readAll), to publish its CRL (toAnswer). The CRL publisher lists the
// issuers of a scope in pages: its rows come from the DB as the row of a
// label does, so the registry does not read each of them again while the
// generation of the org of the row is the one that was taken before the page
// was listed, and the issuer that is built from the row is kept under that
// generation (entry): the one that all has, which is not taken again here,
// since an invalidation that ends after the comparison supersedes the row
// all the same. A page is used for longer than a lookup lasts, though: once
// an invalidation of the org has ended since, the row may be older than it.
// An issuer in memory that is not older than the row still serves, as it
// serves the row of any caller. Otherwise nothing is built from the row, and
// current is false, with no issuer and no error: the caller lists its page
// again from that row, under generations that it takes anew, or leaves the
// read of the row to the registry (Issuer). The errors are those of Issuer.
func (r *Registry) issuerListed(ctx context.Context, row *model.Issuer, all *readings) (issuer *authority.Issuer, current bool, err error) {
	err = r.check()
	if err != nil {
		return nil, false, err
	}
	if !toAnswer.allows(row.Status) {
		return nil, false, errors.WithStack(ErrIssuerNotActive)
	}
	at := r.at(all, row.OrgID.UInt64())
	var entry *issuerEntry
	if r.current(at) {
		if r.listed != nil {
			r.listed()
		}
		entry, err = r.entry(ctx, row, at, toAnswer)
	} else {
		var ok bool
		entry, ok, err = r.inMemory(row, toAnswer)
		if !ok {
			return nil, false, nil
		}
	}
	if err != nil {
		return nil, false, err
	}
	return entry.issuer, true, nil
}

// issuerRow reads the row of the issuer of a row that the caller read
// before, by its ID and under the generation of its org, and returns the row
// as the DB has it now with that generation, and builds nothing: for the CRL
// publisher when another publisher stored a CRL of the issuer first, which
// tells from the row whether a signature is still needed, and resolves the
// signer only then (issuerAt). An issuer that was deleted, or that is of
// another org or project than the row of the caller, is ErrIssuerNotFound,
// and one that publishes no CRL any more is ErrIssuerNotActive (toAnswer).
func (r *Registry) issuerRow(ctx context.Context, row *model.Issuer) (*model.Issuer, reading, error) {
	err := r.check()
	if err != nil {
		return nil, reading{}, err
	}
	read, at, err := r.readRow(ctx, row)
	if err != nil {
		return nil, reading{}, err
	}
	if !toAnswer.allows(read.Status) {
		return nil, reading{}, errors.WithStack(ErrIssuerNotActive)
	}
	return read, at, nil
}

// issuerAt returns the authority issuer of a row that issuerRow read under
// the generation at, to publish its CRL (toAnswer): the one in memory when
// it is not older than the row, or the one that is built from the row and
// kept under that generation (entry)
func (r *Registry) issuerAt(ctx context.Context, row *model.Issuer, at reading) (*authority.Issuer, error) {
	entry, err := r.entry(ctx, row, at, toAnswer)
	if err != nil {
		return nil, err
	}
	return entry.issuer, nil
}

// IssuerBySKID returns the issuer whose Subject Key Identifier is the IKID
// of the certificates it issued, for revocation status: an Active or
// Archived issuer, since an Archived one still answers for its certificates
// (toAnswer); any other is ErrIssuerNotActive and is not built.
// The row says which org it is of, so the lookup takes the generation of
// every org before it reads.
func (r *Registry) IssuerBySKID(ctx context.Context, skid string) (*authority.Issuer, *model.Issuer, error) {
	err := r.check()
	if err != nil {
		return nil, nil, err
	}
	for _, e := range r.built() {
		if e.row.Skid == skid && !e.outdated() && toAnswer.allows(e.row.Status) {
			return e.issuer, e.row, nil
		}
	}
	var all readings
	r.readAll(&all)
	row, err := r.db.GetIssuerBySKID(ctx, skid)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, nil, errors.WithStack(ErrIssuerNotFound)
		}
		return nil, nil, errors.WithMessage(err, "unable to find issuer")
	}
	entry, err := r.entry(ctx, row, r.at(&all, row.OrgID.UInt64()), toAnswer)
	if err != nil {
		return nil, nil, err
	}
	return entry.issuer, entry.row, nil
}

// IssuerByKeyHash returns the issuer whose public key has the hash, as an
// OCSP request identifies it. The issuers in memory are matched for any
// algorithm; a SHA-1 hash is also the Subject Key Identifier of a CA
// certificate this CA issued (RFC 5280 method 1), so it is looked up in the
// DB and checked against the key hash of the loaded issuer. A certificate of
// an issuer that is not in memory and whose key identifier is not its SHA-1
// key hash is not found. An issuer whose key provider was replaced, or the
// profile of whose delegated OCSP responder changed, is built again.
func (r *Registry) IssuerByKeyHash(ctx context.Context, alg crypto.Hash, hash []byte) (*authority.Issuer, *model.Issuer, error) {
	issuer, row, err := r.issuerInMemory(ctx, func(issuer *authority.Issuer) bool {
		return bytes.Equal(issuer.KeyHash(alg), hash)
	})
	if alg == crypto.SHA1 && errors.Is(err, ErrIssuerNotFound) {
		issuer, row, err = r.IssuerBySKID(ctx, hex.EncodeToString(hash))
		if err == nil && !bytes.Equal(issuer.KeyHash(alg), hash) {
			return nil, nil, errors.WithStack(ErrIssuerNotFound)
		}
	}
	return issuer, row, err
}

// IssuerByNameHash returns the issuer whose subject name has the hash, as
// an OCSP request may identify it; only the issuers in memory are matched, and
// one whose key provider was replaced, or the profile of whose delegated OCSP
// responder changed, is built again
func (r *Registry) IssuerByNameHash(ctx context.Context, alg crypto.Hash, hash []byte) (*authority.Issuer, *model.Issuer, error) {
	return r.issuerInMemory(ctx, func(issuer *authority.Issuer) bool {
		return bytes.Equal(issuer.NameHash(alg), hash)
	})
}

// issuerInMemory returns the issuer in memory that matches. One that is
// outdated (its key provider was replaced or left the memory, or the profile
// of its delegated OCSP responder changed) only says which issuer it is: the
// DB has no index of the hashes, so the entry is what finds the row, which is
// read and built again.
func (r *Registry) issuerInMemory(ctx context.Context, match func(issuer *authority.Issuer) bool) (*authority.Issuer, *model.Issuer, error) {
	err := r.check()
	if err != nil {
		return nil, nil, err
	}
	var retired *issuerEntry
	for _, e := range r.built() {
		if !match(e.issuer) || !toAnswer.allows(e.row.Status) {
			continue
		}
		if !e.outdated() {
			return e.issuer, e.row, nil
		}
		retired = e
	}
	if retired == nil {
		return nil, nil, errors.WithStack(ErrIssuerNotFound)
	}
	return r.IssuerBySKID(ctx, retired.row.Skid)
}

// InvalidateIssuer drops the issuer and the resolutions of its label from
// memory, after a mutation of its row is committed, and raises the generation
// of its org. A lookup that read the label or the row before does not put its
// resolution or the issuer it builds from it into memory afterwards: the
// lookups that follow read the row of the mutation.
func (r *Registry) InvalidateIssuer(row *model.Issuer) {
	if row == nil {
		return
	}
	r.invalidate(row.OrgID.UInt64(), func() {
		r.issuers.Remove(row.ID.UInt64())
		r.failures.Remove(row.ID.UInt64())
		invalidateLabel(r.issuerLabels, row.OrgID, row.ProjectID, row.Label)
	})
}

// InvalidateProfile drops the resolutions of the profile label of the scope
// from memory, after a mutation of the profile is committed: a project
// profile from its project, an org profile from every project of the org. A
// lookup that read the label before does not put its resolution back.
//
// The issuers in memory whose settings name the label as their delegated
// OCSP responder, and that resolve it in that scope, were built with what
// the label resolved to before: they are retired, and the next lookup of
// each builds it again, which issues the certificate of its responder with
// the profile the DB has then. They are the issuers of the project for a
// project profile, also when the profile was added over an org-wide one or
// removed from over it, and those of the org and of every project of it for
// an org-wide profile: the issuer of a project that has a profile of its own
// under the label is built again with that same profile, which costs one
// build and cannot leave an issuer with a former definition. An issuer that
// does not name the label as its responder is not touched: a profile that
// signs certificates reaches it by its version (addProfile). A retired
// issuer stays in memory until it is built again, since only an issuer in
// memory says which row a key hash or a name hash of an OCSP request names
// (issuerInMemory).
//
// The rows in memory under a label of the org are dropped when they are of
// an issuer that is retired, or when their settings name the label as the
// responder in that scope. Such a row may be older than the one the DB has,
// after a change by another instance: it may name a profile that the issuer
// no longer has and that this mutation deleted, and an issuer does not load
// with settings that name a missing profile. The next request that names the
// label reads the row again. A lookup that read the row before does not put
// it back, as for the profile.
//
// The issuers are read from memory once, under the lock of the invalidation
// and before the generation of the org is raised. The build of an issuer is
// not under that lock, and it reads the profile after it took the generation:
// an issuer whose build read the profile before the mutation is in memory by
// then and is retired here, or is added afterwards under another generation,
// and is not kept (keepIssuer).
func (r *Registry) InvalidateProfile(orgID, projectID xdb.ID, label string) {
	org, project := orgID.UInt64(), projectID.UInt64()
	r.invalidate(org, func() {
		invalidateLabel(r.profiles, orgID, projectID, label)
		// a build of the org may have failed for this profile
		for _, id := range r.failures.Keys() {
			if f, ok := r.failures.Peek(id); ok && f.row.OrgID.UInt64() == org {
				r.failures.Remove(id)
			}
		}
		retired := map[uint64]bool{}
		for _, e := range r.built() {
			if e.respondsWith(org, project, label) {
				e.responderChanged.Store(true)
				retired[e.row.ID.UInt64()] = true
			}
		}
		for _, key := range r.issuerLabels.Keys() {
			if key.orgID != org {
				continue
			}
			row, ok := r.issuerLabels.Peek(key)
			if !ok {
				continue
			}
			// the settings are read only of a row in the scope of the change
			if retired[row.ID.UInt64()] ||
				(inScope(row, org, project) && respondsWith(row, responderOf(row, label), org, project, label)) {
				r.issuerLabels.Remove(key)
			}
		}
	})
}

// responderOf returns the label of the profile that the settings of the row
// name as the one of its delegated OCSP responder, empty when they name none.
// Settings that cannot be read name the label that is asked about: the row is
// then read again, and the lookup that builds its issuer reports them.
func responderOf(row *model.Issuer, label string) string {
	cfg := new(pb.IssuerConfig)
	if err := row.Config.Unmarshal(cfg); err != nil {
		return label
	}
	return cfg.DelegatedOcspProfile
}

// built returns the issuers in memory, the least recently used first. An
// entry that expired and that the cache has not removed yet is no issuer in
// memory: the cache does not list it.
func (r *Registry) built() []*issuerEntry {
	return r.issuers.Values()
}

// Purge drops every cached issuer and resolution and raises every
// generation: a lookup that read a label or a row before does not put its
// resolution back, nor the issuer it builds from it. The registry goes on:
// Close ends it.
func (r *Registry) Purge() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.issuers.Purge()
	r.issuerLabels.Purge()
	r.profiles.Purge()
	r.failures.Purge()
	r.gens.raiseAll()
}

// invalidate removes entries of the org from memory with drop and then
// raises the generation of the org, as one step for the resolutions and the
// built issuers that the lookups add (keep, keepIssuer)
func (r *Registry) invalidate(orgID uint64, drop func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	drop()
	r.gens.raise(orgID)
}

// generation returns the generation of the org, for a lookup that is about
// to read a label of the org from the DB
func (r *Registry) generation(orgID uint64) uint64 {
	return r.gens.of(orgID)
}

// reading returns the generation of the org for a lookup that is about to get
// what it builds an issuer from: the row of a label or of an ID
func (r *Registry) reading(orgID uint64) reading {
	return reading{
		orgID: orgID,
		gen:   r.gens.of(orgID),
	}
}

// readAll takes the moment of the generations of every org, for a lookup
// that is about to read a row whose org it does not know yet: at gives the
// generation of the org of that row
func (r *Registry) readAll(all *readings) {
	all.seq = r.gens.sequence()
}

// at returns the generation that the org had when readAll took all. When an
// invalidation of the org ended since, that generation is not known any
// more, and the reading is superseded: what was read under it may be older
// than that invalidation.
func (r *Registry) at(all *readings, orgID uint64) reading {
	gen, same := r.gens.at(all.seq, orgID)
	return reading{
		orgID:      orgID,
		gen:        gen,
		superseded: !same,
	}
}

// current reports whether no invalidation of the org of the reading ended
// since it was taken
func (r *Registry) current(at reading) bool {
	return !at.superseded && r.gens.of(at.orgID) == at.gen
}

// covers reports whether an issuer that was built under the generation
// answers a request that took the generation asked: both are of one org, and
// no invalidation of the org ended between the two, or the build is the
// later one. A build under a superseded reading answers its own request
// only: how old it is is not known.
func (at reading) covers(asked reading) bool {
	return !at.superseded && at.orgID == asked.orgID && at.gen >= asked.gen
}

// keep adds the resolution of a label that a lookup read from the DB under
// the generation of its org, unless the org invalidated something since:
// the row may then be older than the mutation that was invalidated. The
// caller returns the row either way and does not read again: its request ran
// beside the mutation. A resolution that is not kept leaves none in memory
// under its key: the one it would have replaced is superseded, and a newer
// one that another lookup put there meanwhile is read again, for one query.
func keep[V any](r *Registry, gen uint64, c *ttlCache[scopeKey, V], key scopeKey, value V) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.gens.of(key.orgID) == gen {
		c.Add(key, value)
		return
	}
	c.Remove(key)
}

// Len returns the number of issuers in memory; none after Close
func (r *Registry) Len() int {
	return r.issuers.Len()
}

// entry returns the built issuer of a row that the registry got under the
// generation at, for the use: the row of a label, of a key identifier, of an
// ID or of a list, which was read from the DB or found in memory after the
// generation was taken. A row whose status does not allow the use is
// ErrIssuerNotActive, and so is an issuer of a later row that does not: every
// issuer that is returned passed answers, and no row is built whose status
// allows refuses. The issuer in memory serves when it is not older than the
// row and not retired. Otherwise the issuer is built, by one request at a
// time (issuerBuild): from the row, or from the row of a retired issuer in
// memory when that one is newer, so that an older row does not replace it.
//
// What is built is returned, and is kept in memory only under the generation
// (keepIssuer). A kept issuer is found in memory by the requests that waited,
// for as long as memory has it. One that is not kept is held by the build:
// a request that waited takes it when the generation of that build is not
// older than its own, since it asked before the invalidation ended that kept
// the issuer out of memory. A request with a newer generation asked after an
// invalidation that the build may not have seen, and builds again. A request
// whose context ends while it waits returns the error of its context, and one
// whose context has ended builds nothing. A build that fails is remembered
// for the row (keepFailure): the requests that waited and the lookups that
// follow get its error (failed), unless the request that built had ended,
// when the next request that waits builds.
func (r *Registry) entry(ctx context.Context, row *model.Issuer, at reading, to use) (*issuerEntry, error) {
	err := r.check()
	if err != nil {
		return nil, err
	}
	if !to.allows(row.Status) {
		return nil, errors.WithStack(ErrIssuerNotActive)
	}
	id := row.ID.UInt64()
	if e, ok := r.issuers.Get(id); ok && e.serves(row) {
		return e.answers(to)
	}
	err = r.failed(row)
	if err != nil {
		return nil, err
	}
	b := r.joinBuild(id)
	err = b.take(ctx)
	if err != nil {
		r.leaveBuild(id, b, false)
		return nil, err
	}
	defer r.leaveBuild(id, b, true)
	if e, ok := r.issuers.Get(id); ok {
		if e.serves(row) {
			return e.answers(to)
		}
		if newer(e.row, row) {
			// the issuer does not serve because it is retired, not because
			// the row is newer: it is not replaced by one of an older row.
			// Its row is in memory now, after the generation was taken.
			row = e.row
		}
	}
	if b.last != nil && b.at.covers(at) && b.last.serves(row) {
		return b.last.answers(to)
	}
	if !to.allows(row.Status) {
		// the row of the retired issuer: no other row gets here
		return nil, errors.WithStack(ErrIssuerNotActive)
	}
	// the build that this request waited for may have failed
	err = r.failed(row)
	if err != nil {
		return nil, err
	}
	if ctx.Err() != nil {
		return nil, requestEnded(ctx)
	}
	providers := r.providersGeneration(row.OrgID.UInt64())
	e, err := r.build(ctx, row)
	if err != nil {
		r.keepFailure(ctx, at, &buildFailure{
			row:       row,
			err:       err,
			providers: providers,
		})
		return nil, err
	}
	if r.keepIssuer(at, e) {
		// memory has it, and says for how long: a request that waited finds
		// it there, or builds again when it expired
		b.last = nil
	} else {
		b.last, b.at = e, at
	}
	return e.answers(to)
}

// entryOf returns the built issuer of a row that the caller of the registry
// read, for the use. The registry cannot tell when it was read: before a
// mutation that was invalidated since, for one. So the row only says which
// issuer the caller means, in which org and project, and which version of it
// the caller knows; its status must allow the use. An issuer in memory that
// is not older and not retired serves. Otherwise the registry reads the row
// by its ID itself, under the generation of its org, and the issuer is the
// one of the row it read (entry): of a later version than the caller has
// when the issuer changed meanwhile, ErrIssuerNotFound when it was deleted,
// and ErrIssuerNotActive, with nothing built, when its status no longer
// allows the use. The issuer in memory and the row that is read are those of
// the ID, whatever the caller says of it: one of another org or project than
// the row of the caller is ErrIssuerNotFound, from memory as from the DB,
// and before its status tells anything. That is one read for a request that
// memory does not serve, before it builds or waits for a build, and none for
// a request that memory serves.
func (r *Registry) entryOf(ctx context.Context, row *model.Issuer, to use) (*issuerEntry, error) {
	err := r.check()
	if err != nil {
		return nil, err
	}
	if !to.allows(row.Status) {
		return nil, errors.WithStack(ErrIssuerNotActive)
	}
	e, ok, err := r.inMemory(row, to)
	if ok {
		return e, err
	}
	read, at, err := r.readRow(ctx, row)
	if err != nil {
		return nil, err
	}
	return r.entry(ctx, read, at, to)
}

// inMemory returns the issuer in memory that serves a row that the caller of
// the registry read, for the use: one that is not older than the row and not
// retired. ok is false when memory has none. The issuer of another org or
// project than the row is ErrIssuerNotFound, and one whose own row does not
// allow the use is ErrIssuerNotActive, both with ok true: memory answered.
func (r *Registry) inMemory(row *model.Issuer, to use) (e *issuerEntry, ok bool, err error) {
	e, ok = r.issuers.Get(row.ID.UInt64())
	if !ok || !e.serves(row) {
		return nil, false, nil
	}
	if !sameTenant(e.row, row) {
		return nil, true, errors.WithStack(ErrIssuerNotFound)
	}
	e, err = e.answers(to)
	return e, true, err
}

// readRow reads the row of the issuer of a row that the caller of the
// registry read, by its ID, and returns it with the generation of its org,
// which it takes before the read: what an issuer of the row is built and
// kept under. An issuer that was deleted, or that is of another org or
// project than the row of the caller, is ErrIssuerNotFound.
func (r *Registry) readRow(ctx context.Context, row *model.Issuer) (*model.Issuer, reading, error) {
	at := r.reading(row.OrgID.UInt64())
	read, err := r.db.GetIssuer(ctx, row.ID.UInt64())
	if err != nil {
		if db.IsNotFound(err) {
			return nil, reading{}, errors.WithStack(ErrIssuerNotFound)
		}
		return nil, reading{}, errors.WithMessage(err, "unable to find issuer")
	}
	if !sameTenant(read, row) {
		// the ID is of an issuer of another org or project than the caller
		// says
		return nil, reading{}, errors.WithStack(ErrIssuerNotFound)
	}
	return read, at, nil
}

// joinBuild returns the build of the issuer with the row ID, for a request
// that is about to wait for its turn: the one that other requests of the
// issuer have or wait for, or a new one
func (r *Registry) joinBuild(id uint64) *issuerBuild {
	r.buildsMu.Lock()
	defer r.buildsMu.Unlock()
	b, ok := r.builds[id]
	if !ok {
		b = &issuerBuild{turn: make(chan struct{}, 1)}
		r.builds[id] = b
	}
	b.requests++
	if r.joined != nil {
		r.joined(id, b.requests)
	}
	return b
}

// leaveBuild ends the part of a request in a build: it leaves the build,
// which goes with its last request, and then gives the turn back when it has
// it (turn), so the request that gets the turn next finds the number of the
// requests without this one. A request whose context ended while it waited
// has no turn to give. A request that comes when the build is gone begins a
// new one, beside a request that has nothing left to do but give its turn
// back.
func (r *Registry) leaveBuild(id uint64, b *issuerBuild, turn bool) {
	r.buildsMu.Lock()
	b.requests--
	if b.requests == 0 {
		delete(r.builds, id)
	}
	r.buildsMu.Unlock()
	if turn {
		<-b.turn
	}
}

// failed returns the error of the build of the issuer of the row when the
// registry remembers one for this version of the row or for a later one, and
// nil otherwise: a row that is newer than the one that failed is built, and
// so is the row when a key provider of its org was replaced or forgotten
// since that build began, which may have been what failed. The row is one
// that the registry read, not the one of a caller: the status and the tenant
// of what the DB has are checked before a failure answers (entryOf, entry).
func (r *Registry) failed(row *model.Issuer) error {
	f, ok := r.failures.Peek(row.ID.UInt64())
	if !ok || newer(row, f.row) || f.providers != r.providersGeneration(row.OrgID.UInt64()) {
		return nil
	}
	return f.err
}

// providersGeneration returns the generation of the key providers of the
// org (OrgKeyProviders: Forget and Refresh raise it), or zero for keys
// without key providers of orgs
func (r *Registry) providersGeneration(orgID uint64) uint64 {
	if r.keys == nil || r.keys.orgs == nil {
		return 0
	}
	return r.keys.orgs.generation(orgID)
}

// keepFailure remembers that the build of the row failed, for
// buildFailureTTL, as keepIssuer keeps an issuer: only while the generation
// is the one that the lookup took, since the row, or the profile of its
// responder, may otherwise be older than a mutation that was invalidated. A
// failure of a request whose context has ended, or of a registry or of key
// providers that are closed, says nothing of the issuer and is not
// remembered.
func (r *Registry) keepFailure(ctx context.Context, at reading, f *buildFailure) {
	if ctx.Err() != nil ||
		errors.Is(f.err, context.Canceled) ||
		errors.Is(f.err, context.DeadlineExceeded) ||
		errors.Is(f.err, ErrOrgKeyProvidersClosed) {
		return
	}
	r.mu.Lock()
	defer r.mu.Unlock()
	if r.closed.Load() || at.orgID != f.row.OrgID.UInt64() || !r.current(at) {
		return
	}
	r.failures.Add(f.row.ID.UInt64(), f)
}

// keepIssuer adds an issuer that a lookup built under the generation at,
// unless the org invalidated something since, or the registry is closed: the
// row of the issuer, or the profile of its responder, may then be older than
// the mutation that was invalidated. The lookup returns the issuer either
// way: its request ran beside the mutation. An issuer that is not kept
// changes nothing in memory, where a retired issuer of the row stays: only
// an issuer in memory says which row a hash of an OCSP request names
// (issuerInMemory), and the lookup that finds it builds it again. It reports
// whether the issuer is kept.
func (r *Registry) keepIssuer(at reading, e *issuerEntry) bool {
	r.mu.Lock()
	defer r.mu.Unlock()
	if at.orgID != e.row.OrgID.UInt64() || !r.current(at) {
		return false
	}
	// what failed before is over
	r.failures.Remove(e.row.ID.UInt64())
	return r.issuers.Add(e.row.ID.UInt64(), e)
}

// serves returns true when the built issuer is the one of the row
func (e *issuerEntry) serves(row *model.Issuer) bool {
	return !newer(row, e.row) && !e.outdated()
}

// answers returns the built issuer to a lookup with the use, or
// ErrIssuerNotActive when the status of the row it was built from does not
// allow the use: an issuer of a later row than the lookup has, which was
// archived since, does not sign
func (e *issuerEntry) answers(to use) (*issuerEntry, error) {
	if !to.allows(e.row.Status) {
		return nil, errors.WithStack(ErrIssuerNotActive)
	}
	return e, nil
}

// sameTenant reports whether two rows of an issuer are of one org and one
// project: the row that a caller passes names the issuer of its ID in the
// scope the caller read it in, and an issuer of another scope does not
// answer it
func sameTenant(a, b *model.Issuer) bool {
	return a.OrgID.UInt64() == b.OrgID.UInt64() &&
		a.ProjectID.UInt64() == b.ProjectID.UInt64()
}

// signsFor reports whether the issuer of the row signs the requests of the
// scope, as the issuer that a label of the scope resolves to does
// (FindIssuer): it is of the org, and of the project or of none
func signsFor(row *model.Issuer, orgID, projectID uint64) bool {
	project := row.ProjectID.UInt64()
	return row.OrgID.UInt64() == orgID &&
		(project == 0 || project == projectID)
}

// outdated returns true when the issuer is built again whatever row a lookup
// has: its key provider was replaced, or the profile of its delegated OCSP
// responder changed. It still says which issuer it is (issuerInMemory).
func (e *issuerEntry) outdated() bool {
	return e.provider.Retired() || e.responderChanged.Load()
}

// respondsWith reports whether the issuer was built with the profile that
// the label resolved to in the scope as the one of its delegated OCSP
// responder, or would be now: its settings name the label, and it is of the
// project, or of the org or any of its projects when the project is zero. An
// issuer resolves the label in its own project, then in the org, so the
// org-wide issuers and those of other projects do not see a project profile.
// An issuer without a responder has none under any label, an empty one too.
func (e *issuerEntry) respondsWith(orgID, projectID uint64, label string) bool {
	return respondsWith(e.row, e.responder, orgID, projectID, label)
}

// respondsWith reports whether an issuer with the row, whose settings name
// the responder, resolves the label in the scope as the profile of its
// delegated OCSP responder
func respondsWith(row *model.Issuer, responder string, orgID, projectID uint64, label string) bool {
	return responder != "" &&
		responder == label &&
		inScope(row, orgID, projectID)
}

// inScope reports whether the row is of the project, or of the org or any of
// its projects when the project is zero
func inScope(row *model.Issuer, orgID, projectID uint64) bool {
	return row.OrgID.UInt64() == orgID &&
		(projectID == 0 || row.ProjectID.UInt64() == projectID)
}

// newer returns true when the row was updated after the built one
func newer(row, built *model.Issuer) bool {
	return row.UpdatedAt.UTC().After(built.UpdatedAt.UTC())
}

// build creates the authority issuer of the row: its runtime settings, the
// profile of its delegated OCSP responder when it has one, its key and its
// certificate chain
func (r *Registry) build(ctx context.Context, row *model.Issuer) (*issuerEntry, error) {
	id := idString(row.ID)
	if row.Pem == "" {
		return nil, errors.Errorf("issuer %s has no certificate", id)
	}
	cfg, err := row.GetConfig()
	if err != nil {
		return nil, err
	}
	acfg, err := pbconv.IssuerConfigFromPb(row.Label, cfg)
	if err != nil {
		return nil, errors.WithMessagef(err, "invalid config of issuer %s", id)
	}
	if name := acfg.AIA.DelegatedOCSPProfile; name != "" {
		ap, err := r.responderProfile(ctx, row, cfg)
		// the profile of the request exists: a responder profile the issuer
		// names and that is missing or not bound to it is the issuer's
		// failure, not one the caller fixes by changing the request
		switch {
		case errors.Is(err, ErrProfileNotFound):
			return nil, errors.Errorf("delegated OCSP profile %q of issuer %s is not found", name, id)
		case errors.Is(err, ErrProfileNotAllowed):
			return nil, errors.Errorf("delegated OCSP profile %q is not bound to issuer %s", name, id)
		case err != nil:
			return nil, errors.WithMessagef(err, "delegated OCSP profile %q of issuer %s", name, id)
		}
		acfg.Profiles[name] = ap
	}
	kp, err := r.keys.orgProviderOf(ctx, row)
	if err != nil {
		return nil, err
	}
	signer, err := r.keys.signer(ctx, kp, row)
	if err != nil {
		return nil, err
	}
	issuer, err := createIssuer(acfg, []byte(row.Pem), []byte(row.ChainPem), []byte(row.RootPem), signer)
	if err != nil {
		return nil, errors.WithMessagef(err, "unable to create issuer %s", id)
	}
	logger.ContextKV(ctx, xlog.DEBUG,
		"status", "issuer_loaded",
		"issuer_id", id,
		"org_id", idString(row.OrgID),
		"project_id", idString(row.ProjectID),
		"issuer", row.Label,
		"skid", row.Skid)
	return &issuerEntry{
		row:       row,
		issuer:    issuer,
		allowed:   cfg.AllowedProfiles,
		provider:  kp,
		responder: acfg.AIA.DelegatedOCSPProfile,
	}, nil
}

// responderProfile returns the profile of the delegated OCSP responder that
// the settings of the issuer name, resolved in the scope of the issuer. It is
// read from the DB, as the check of the settings reads it: with an older one in
// memory an issuer that passed the check would not load. The issuer keeps it
// for as long as it is in memory, so a change of what the label resolves to
// retires the issuer (InvalidateProfile). It is
// ErrProfileNotFound, or ErrProfileNotAllowed when the profile does not bind to
// the issuer.
func (r *Registry) responderProfile(ctx context.Context, row *model.Issuer, cfg *pb.IssuerConfig) (*authority.CertProfile, error) {
	p, err := r.readProfile(ctx, scopeKey{
		orgID:     row.OrgID.UInt64(),
		projectID: row.ProjectID.UInt64(),
		label:     cfg.DelegatedOcspProfile,
	})
	if err != nil {
		return nil, err
	}
	if !profileBinds(p, row.Label, cfg.AllowedProfiles) {
		return nil, errors.WithStack(ErrProfileNotAllowed)
	}
	return AuthorityProfile(p)
}

// CheckResponderProfile checks that the registry can load an issuer with the
// label and the settings, as far as its delegated OCSP responder goes: an
// issuer it cannot load signs nothing, not only no OCSP response. The profile
// is the one that the name of the responder resolves to in the scope of the
// issuer, or would after a change; nil is no profile, and an inactive one is
// none. The caller reads it from the DB: the registry may have an older one in
// memory. It binds as when the issuer is loaded, and the authority accepts it
// as the one of a responder. The issuer needs no certificate and no key yet.
// What the settings or the profile cause is ErrInvalidIssuerRequest.
func CheckResponderProfile(label string, cfg *pb.IssuerConfig, p *model.CertificateProfile) error {
	name := cfg.GetDelegatedOcspProfile()
	if name == "" {
		return nil
	}
	if p == nil || p.Status != pb.ItemStatus_Active {
		return invalidIssuerRequest("delegated OCSP profile %q is not found", name)
	}
	if !profileBinds(p, label, cfg.AllowedProfiles) {
		return invalidIssuerRequest("delegated OCSP profile %q is not bound to the issuer", name)
	}
	profile, err := AuthorityProfile(p)
	if err != nil {
		return errors.WithMessagef(err, "delegated OCSP profile %q", name)
	}
	acfg, err := pbconv.IssuerConfigFromPb(label, cfg)
	if err != nil {
		return invalidIssuerRequest("%s", err.Error())
	}
	acfg.Profiles[name] = profile
	// the rules of the authority for the profile run only when it creates an
	// issuer, so it creates one with a key of its own that is dropped
	certPEM, signer, err := throwawayCA()
	if err != nil {
		return err
	}
	_, err = createIssuer(acfg, certPEM, nil, nil, signer)
	if err != nil {
		return invalidIssuerRequest("%s", err.Error())
	}
	return nil
}

// throwawayCA returns a self-signed CA certificate and its key, which sign
// nothing: they stand for an issuer whose settings are checked
func throwawayCA() ([]byte, crypto.Signer, error) {
	key, err := ecdsa.GenerateKey(elliptic.P256(), rand.Reader)
	if err != nil {
		return nil, nil, errors.WithMessage(err, "unable to generate key")
	}
	now := time.Now()
	template := &x509.Certificate{
		SerialNumber:          big.NewInt(1),
		Subject:               pkix.Name{CommonName: "Settings Check"},
		NotBefore:             now.Add(-time.Hour),
		NotAfter:              now.Add(time.Hour),
		KeyUsage:              x509.KeyUsageCertSign | x509.KeyUsageCRLSign,
		BasicConstraintsValid: true,
		IsCA:                  true,
	}
	der, err := x509.CreateCertificate(rand.Reader, template, template, key.Public(), key)
	if err != nil {
		return nil, nil, errors.WithMessage(err, "unable to create certificate")
	}
	return pem.EncodeToMemory(&pem.Block{Type: "CERTIFICATE", Bytes: der}), key, nil
}

// profileBinds reports whether the profile binds to the issuer with the label:
// by the label, or to any issuer that lists it in AllowedProfiles
func profileBinds(p *model.CertificateProfile, label string, allowed []string) bool {
	if p.IssuerLabel == model.AnyIssuerLabel {
		return slices.Contains(allowed, p.Label)
	}
	return p.IssuerLabel == label
}

// addProfile registers the profile on the issuer under its versioned name,
// once per version of the profile, and returns the name and the profile. The
// errors of a request name the profile by its label (DisplayName): a caller
// does not know the versioned name.
func addProfile(issuer *authority.Issuer, p *model.CertificateProfile) (string, *authority.CertProfile, error) {
	name := profileName(p)
	if ap := issuer.Profile(name); ap != nil {
		return name, ap, nil
	}
	ap, err := AuthorityProfile(p)
	if err != nil {
		return "", nil, err
	}
	ap.DisplayName = p.Label
	issuer.AddProfile(name, ap)
	return name, ap, nil
}

// profileName is the name a profile row is registered under in an issuer.
// An issuer serves profiles of several scopes with equal labels, and a
// replaced profile keeps its ID, so the name is the ID and the version: every
// replacement gives the row an updated_at that is greater by a millisecond or
// more.
func profileName(p *model.CertificateProfile) string {
	return idString(p.ID) + "@" + strconv.FormatInt(p.UpdatedAt.UnixMilli(), 10)
}

// idString formats an ID of a row that goroutines share: xdb.ID.String
// caches its result without synchronization, so the cached rows are never
// formatted with it
func idString(id xdb.ID) string {
	return xdb.IDString(id.UInt64())
}

// AuthorityProfile converts a profile row to the profile the authority
// signs with. It reads the row only: a row the registry returned is shared
// with other requests, and its IDs must not be formatted (model.Definition).
func AuthorityProfile(p *model.CertificateProfile) (*authority.CertProfile, error) {
	def, err := p.Definition()
	if err != nil {
		return nil, err
	}
	ap, err := pbconv.ProfileFromPb(def)
	if err != nil {
		return nil, errors.WithMessagef(err, "profile %s", idString(p.ID))
	}
	return ap, nil
}

// invalidateLabel removes the resolutions of the label of the scope: the
// exact key of a project scope, every key of the org for the org scope
func invalidateLabel[V any](c *ttlCache[scopeKey, V], orgID, projectID xdb.ID, label string) {
	org := orgID.UInt64()
	if project := projectID.UInt64(); project != 0 {
		c.Remove(scopeKey{
			orgID:     org,
			projectID: project,
			label:     label,
		})
		return
	}
	for _, key := range c.Keys() {
		if key.orgID == org && key.label == label {
			c.Remove(key)
		}
	}
}

// createIssuer creates the authority issuer of a certificate, its chain and
// its root. A self-signed certificate is its own root and the bundler
// refuses it as a leaf under trust roots, so it is built without them, as
// the authority builds its roots.
//
// The signer must have the key of the certificate (ErrKeyNotOfCertificate):
// the authority does not compare them, and the standard library does it for
// a certificate only, so an issuer with another key would sign CRLs that do
// not verify. The reference of a key in a provider can come to name another
// key after the issuer was made.
func createIssuer(cfg *authority.IssuerConfig, certPEM, chainPEM, rootPEM []byte, signer crypto.Signer) (*authority.Issuer, error) {
	crt, err := certutil.ParseFromPEM(certPEM)
	if err != nil {
		return nil, errors.WithMessage(err, "invalid certificate")
	}
	if signer != nil && !PublicKeysEqual(signer.Public(), crt.PublicKey) {
		return nil, errors.WithStack(ErrKeyNotOfCertificate)
	}
	if IsSelfSigned(crt) {
		chainPEM, rootPEM = nil, nil
	}
	return authority.CreateIssuer(cfg, certPEM, chainPEM, rootPEM, signer)
}
