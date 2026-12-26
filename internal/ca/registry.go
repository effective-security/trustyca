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
	"github.com/hashicorp/golang-lru/v2/expirable"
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
	// genStripeBits is the binary logarithm of genStripes
	genStripeBits = 8
	// genStripes is the number of generations the orgs share. Two orgs with
	// one generation cost each other a lookup that is not kept, and nothing
	// else.
	genStripes = 1 << genStripeBits
	// genSpread is 2^64 divided by the golden ratio: the upper bits of its
	// product with an ID depend on every bit of the ID. The lower bits of an
	// ID name the machine that made it, so they alone would give the orgs of
	// a deployment one generation.
	genSpread = 0x9E3779B97F4A7C15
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
// Once an invalidation has returned, memory has nothing of what it covers
// that a lookup of the registry read before it, and no such lookup adds it
// later: the resolutions of the label and the issuer of the row for
// InvalidateIssuer, the resolutions of the label for InvalidateProfile,
// everything for Purge. The lookup still returns what it read to its caller,
// a request that ran beside the mutation. This is how it holds:
//
//   - Every org has a generation (gens, by a hash of its ID), and the
//     registry counts its invalidations (epoch). An invalidation names its
//     org: under mu it raises the count, removes its entries and then raises
//     the generation of the org. Purge raises every generation.
//   - A lookup takes the generation of its org before it reads what it may
//     keep, from the DB or from memory, and adds it under mu only while the
//     generation is the same (keep). What it took from memory before the
//     removal has the former generation; what is in memory after it was read
//     after the mutation.
//   - The lookup by key identifier learns the org from the row. It takes the
//     count before it reads, and the generation of the org and the count
//     again after: with the same count nothing was invalidated since it
//     began, so the generation is the one it began with; otherwise the row
//     may be older than an invalidation of its org, and what it builds is
//     returned and not kept.
//   - An invalidation in another org changes nothing for a lookup, unless
//     the two orgs share a generation, which costs a lookup that is not kept.
//
// Two things are not covered. A row that a caller read itself and passes
// (Issuer, ResolveRequest.Issuer) is as new as the caller read it: one that
// is older than a mutation is built and kept, and the lookups by key
// identifier and by hash, which look in memory first, find it until a lookup
// has a newer row of the issuer, which for an archived or a destroyed issuer
// is never, so until the TTL or an eviction. And InvalidateProfile drops the
// resolutions of a profile, not the issuers in memory that were built with
// it as their delegated OCSP responder: they keep it until they are built
// again.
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
	issuers *expirable.LRU[uint64, *issuerEntry]
	// issuerLabels caches the row a scope and label resolve to, under the
	// requested scope: a project key may hold the org-wide row
	issuerLabels *expirable.LRU[scopeKey, *model.Issuer]
	// profiles caches the profile a scope and label resolve to
	profiles *expirable.LRU[scopeKey, *model.CertificateProfile]
	// flights are the builds of issuers in progress, by row ID: the lookups
	// that arrive while an issuer is built wait for that build, so that a
	// burst of cold requests loads its key once. A build is here until it
	// ends and no longer: its result is in memory only when it is kept.
	flights map[uint64]*flight
	// flightMu guards flights and the count of the lookups that wait
	flightMu sync.Mutex

	// gens are the generations of the orgs, each picked by genStripe: an
	// invalidation raises the one of its org, after it removed its entries
	gens [genStripes]atomic.Uint64
	// epoch counts the invalidations of the registry, each before it removes
	// its entries: a lookup that knows its org only from what it read tells
	// by it that nothing was invalidated meanwhile
	epoch atomic.Uint64
	// mu makes an invalidation (invalidate) and the comparison of the
	// generation with the addition (keep) exclude each other. It is not held
	// over a read of the DB or a request to a key provider, and a lookup
	// that is served from memory does not take it.
	mu sync.Mutex
}

// generation is the generation of an org as a lookup found it before it read
// what it may keep
type generation struct {
	// stripe is the index of the generation of the org in Registry.gens
	stripe int
	// gen is its value
	gen uint64
	// unkept is set for a lookup that learned its org from a row it read
	// while something was invalidated: the row may be older than an
	// invalidation that gen already counts, so nothing of it is kept. epoch
	// is then the count of invalidations the lookup began with: two such
	// lookups with one count and one generation ran beside the same
	// invalidations.
	unkept bool
	epoch  uint64
}

// flight is the build of an issuer in progress
type flight struct {
	// g is the generation of the lookup that builds
	g generation
	// done is closed when the build has ended; entry is then the issuer,
	// nil when the build failed
	done  chan struct{}
	entry *issuerEntry
	// waiting is the number of lookups that wait for the build, under
	// Registry.flightMu; the tests of a burst read it
	waiting int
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
	// IssuerLabel is ignored
	Issuer *model.Issuer
}

// Resolution is the issuer and the profile that sign a request
type Resolution struct {
	// Issuer signs with the key of Row
	Issuer *authority.Issuer
	// Row is the issuer row
	Row *model.Issuer
	// ProfileRow is the profile row the request resolved to
	ProfileRow *model.CertificateProfile
	// Profile is the authority profile of ProfileRow
	Profile *authority.CertProfile
	// ProfileName is the name Profile is registered under in Issuer; a
	// csr.SignRequest names it in Profile
	ProfileName string
}

// NewRegistry returns a registry over the CA tables and the key management
func NewRegistry(caDb db.CaReadonlyDb, keys *Keys, opts Options) *Registry {
	ttl := cmp.Or(opts.TTL, DefaultCacheTTL)
	size := cmp.Or(opts.Size, DefaultCacheSize)
	return &Registry{
		db:           caDb,
		keys:         keys,
		catalog:      opts.Catalog,
		urls:         opts.IssuerURLs,
		issuers:      expirable.NewLRU[uint64, *issuerEntry](size, nil, ttl),
		issuerLabels: expirable.NewLRU[scopeKey, *model.Issuer](size*labelCacheFactor, nil, ttl),
		profiles:     expirable.NewLRU[scopeKey, *model.CertificateProfile](size*labelCacheFactor, nil, ttl),
		flights:      map[uint64]*flight{},
	}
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
// signs with that issuer, not with the one its label resolves to.
func (r *Registry) Resolve(ctx context.Context, req *ResolveRequest) (*Resolution, error) {
	if req == nil || req.Profile == "" {
		return nil, errors.New("profile is required")
	}
	// before the label is looked up: the issuer is built from its row, which
	// is of the org of the request, or the one the caller passes
	orgID := req.OrgID
	if req.Issuer != nil {
		orgID = req.Issuer.OrgID
	}
	g := r.generation(orgID.UInt64())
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
	row := req.Issuer
	if row == nil {
		row, err = r.FindIssuer(ctx, req.OrgID, req.ProjectID, label)
		if err != nil {
			return nil, err
		}
	}
	if row.Status != pb.IssuerStatus_Active {
		return nil, errors.WithStack(ErrIssuerNotActive)
	}
	entry, err := r.entry(ctx, g, row)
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

// FindProfile returns the active profile with the label of the project, or
// of the org when the project has none; an inactive profile is not found
// and does not fall back to the org
func (r *Registry) FindProfile(ctx context.Context, orgID, projectID xdb.ID, label string) (*model.CertificateProfile, error) {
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
// profile is not kept, and the resolution in memory that it would have
// replaced is dropped: another row, or an older version of the row.
func (r *Registry) readProfile(ctx context.Context, key scopeKey) (*model.CertificateProfile, error) {
	g := r.generation(key.orgID)
	p, err := r.db.FindProfile(ctx, key.orgID, key.projectID, key.label)
	if err != nil && xdb.IsNotFoundError(err) && key.projectID != 0 {
		p, err = r.db.FindProfile(ctx, key.orgID, 0, key.label)
	}
	if err != nil {
		if xdb.IsNotFoundError(err) {
			r.profiles.Remove(key)
			return nil, errors.WithStack(ErrProfileNotFound)
		}
		return nil, errors.WithMessage(err, "unable to find profile")
	}
	if p.Status != pb.ItemStatus_Active {
		r.profiles.Remove(key)
		return nil, errors.WithStack(ErrProfileNotFound)
	}
	keep(r, g, r.profiles, key, p, func(cur *model.CertificateProfile) bool {
		return cur.ID != p.ID || p.UpdatedAt.UTC().After(cur.UpdatedAt.UTC())
	})
	return p, nil
}

// FindIssuer returns the issuer with the label of the project, or of the
// org when the project has none, in any lifecycle status: of the issuers that
// share the label the Active one, else the Pending one, else the newest. Only
// an Active issuer is kept in memory under its label, and not one that was
// read while its org invalidated something: it is returned, to a request
// that ran beside the mutation, and the next lookup reads the label again
func (r *Registry) FindIssuer(ctx context.Context, orgID, projectID xdb.ID, label string) (*model.Issuer, error) {
	key := scopeKey{
		orgID:     orgID.UInt64(),
		projectID: projectID.UInt64(),
		label:     label,
	}
	if m, ok := r.issuerLabels.Get(key); ok {
		return m, nil
	}
	g := r.generation(key.orgID)
	m, err := r.db.FindIssuer(ctx, key.orgID, key.projectID, key.label)
	if err != nil && xdb.IsNotFoundError(err) && key.projectID != 0 {
		m, err = r.db.FindIssuer(ctx, key.orgID, 0, key.label)
	}
	if err != nil {
		if xdb.IsNotFoundError(err) {
			return nil, errors.WithStack(ErrIssuerNotFound)
		}
		return nil, errors.WithMessage(err, "unable to find issuer")
	}
	if m.Status == pb.IssuerStatus_Active {
		// any other issuer may be activated, or give its label to an Active
		// one, by another instance: it is read again, so that the label signs
		// from then on
		keep(r, g, r.issuerLabels, key, m, nil)
	}
	return m, nil
}

// Issuer returns the authority issuer of the row, built from its
// certificate, chain and key on the first use and kept until the TTL, an
// eviction or an invalidation. The caller read the row: the registry does
// not know whether that was before a mutation that it was told of since.
func (r *Registry) Issuer(ctx context.Context, row *model.Issuer) (*authority.Issuer, error) {
	entry, err := r.entry(ctx, r.generation(row.OrgID.UInt64()), row)
	if err != nil {
		return nil, err
	}
	return entry.issuer, nil
}

// IssuerBySKID returns the issuer whose Subject Key Identifier is the IKID
// of the certificates it issued, for revocation status: an Active or
// Archived issuer, since an Archived one still answers for its certificates
func (r *Registry) IssuerBySKID(ctx context.Context, skid string) (*authority.Issuer, *model.Issuer, error) {
	// the org is the one of the row, which is not read yet
	epoch := r.epoch.Load()
	for _, e := range r.issuers.Values() {
		if e.row.Skid == skid && !e.provider.Retired() {
			return e.issuer, e.row, nil
		}
	}
	row, err := r.db.GetIssuerBySKID(ctx, skid)
	if err != nil {
		if xdb.IsNotFoundError(err) {
			return nil, nil, errors.WithStack(ErrIssuerNotFound)
		}
		return nil, nil, errors.WithMessage(err, "unable to find issuer")
	}
	if row.Status != pb.IssuerStatus_Active && row.Status != pb.IssuerStatus_Archived {
		return nil, nil, errors.WithStack(ErrIssuerNotActive)
	}
	entry, err := r.entry(ctx, r.generationSince(epoch, row.OrgID.UInt64()), row)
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
// key hash is not found. An issuer whose key provider was replaced is built
// again.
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
// one whose key provider was replaced is built again
func (r *Registry) IssuerByNameHash(ctx context.Context, alg crypto.Hash, hash []byte) (*authority.Issuer, *model.Issuer, error) {
	return r.issuerInMemory(ctx, func(issuer *authority.Issuer) bool {
		return bytes.Equal(issuer.NameHash(alg), hash)
	})
}

// issuerInMemory returns the issuer in memory that matches. One whose key
// provider was replaced, or left the memory, only says which issuer it is:
// the DB has no index of the hashes, so the entry is what finds the row, which
// is read and built again.
func (r *Registry) issuerInMemory(ctx context.Context, match func(issuer *authority.Issuer) bool) (*authority.Issuer, *model.Issuer, error) {
	var retired *issuerEntry
	for _, e := range r.issuers.Values() {
		if !match(e.issuer) {
			continue
		}
		if !e.provider.Retired() {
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
// memory, after a mutation of its row is committed. A lookup of the registry
// that read the row before, by its label or by its key identifier, does not
// put it back: not the resolution of the label, and not the issuer it builds
// from the row, which the lookups by key identifier and by hash find in
// memory. A row that a caller read before and passes afterwards (Issuer,
// ResolveRequest.Issuer) is built and kept.
func (r *Registry) InvalidateIssuer(row *model.Issuer) {
	if row == nil {
		return
	}
	r.invalidate(row.OrgID.UInt64(), func() {
		r.issuers.Remove(row.ID.UInt64())
		invalidateLabel(r.issuerLabels, row.OrgID, row.ProjectID, row.Label)
	})
}

// InvalidateProfile drops the resolutions of the profile label of the scope
// from memory, after a mutation of the profile is committed: a project
// profile from its project, an org profile from every project of the org. A
// lookup that read the profile before does not put it back. The issuers in
// memory that were built with the profile as their delegated OCSP responder
// are not dropped.
func (r *Registry) InvalidateProfile(orgID, projectID xdb.ID, label string) {
	r.invalidate(orgID.UInt64(), func() {
		invalidateLabel(r.profiles, orgID, projectID, label)
	})
}

// Purge drops every cached issuer and resolution; a lookup that read one
// before does not put it back
func (r *Registry) Purge() {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.epoch.Add(1)
	r.issuers.Purge()
	r.issuerLabels.Purge()
	r.profiles.Purge()
	for i := range r.gens {
		r.gens[i].Add(1)
	}
}

// invalidate removes entries of the org from memory with drop, as one step
// for the additions. The order matters to the lookups, which take no lock.
// The count is raised first: a lookup by key identifier that finds it
// unchanged after it took the generation of the org began after every
// invalidation that the generation counts. The generation is raised last: a
// lookup that takes the new one finds nothing in memory that the
// invalidation covers, and one that found it before has the former one, so
// that keep refuses what it builds from it.
func (r *Registry) invalidate(orgID uint64, drop func()) {
	r.mu.Lock()
	defer r.mu.Unlock()
	r.epoch.Add(1)
	drop()
	r.gens[genStripe(orgID)].Add(1)
}

// genStripe returns the index of the generation of the org
func genStripe(orgID uint64) int {
	return int((orgID * genSpread) >> (64 - genStripeBits))
}

// generation returns the generation of the org for a lookup that has not
// read yet what it may keep
func (r *Registry) generation(orgID uint64) generation {
	stripe := genStripe(orgID)
	return generation{
		stripe: stripe,
		gen:    r.gens[stripe].Load(),
	}
}

// generationSince returns the generation of the org for a lookup that
// learned the org from the row it read, and that took the count of
// invalidations before the read. With the same count nothing was invalidated
// meanwhile, and the generation is the one the lookup would have taken
// before the read. Otherwise the lookup keeps nothing: the row may be older
// than an invalidation of the org.
func (r *Registry) generationSince(epoch, orgID uint64) generation {
	g := r.generation(orgID)
	if r.epoch.Load() != epoch {
		g.unkept = true
		g.epoch = epoch
	}
	return g
}

// keep adds to the cache what a lookup read under the generation, unless the
// org invalidated something since the lookup took it: what the lookup read
// may then be older than the mutation that was invalidated. The caller uses
// the value either way and does not read again: its request ran beside the
// mutation, and no second read stops one that already has its issuer from
// signing with it.
//
// A value that is not kept still drops the one in memory that it replaces,
// when replaces says so of it: the lookup read something newer than that,
// and a removal is safe under any generation.
func keep[K comparable, V any](r *Registry, g generation, c *expirable.LRU[K, V], key K, value V, replaces func(cur V) bool) {
	r.mu.Lock()
	defer r.mu.Unlock()
	if !g.unkept && r.gens[g.stripe].Load() == g.gen {
		c.Add(key, value)
		return
	}
	if replaces == nil {
		return
	}
	if cur, ok := c.Peek(key); ok && replaces(cur) {
		c.Remove(key)
	}
}

// Len returns the number of issuers in memory
func (r *Registry) Len() int {
	return r.issuers.Len()
}

// entry returns the built issuer of the row, building it when it is not in
// memory, the row is newer than the build, or the key provider of the org it
// was built with was replaced. The generation is the one the lookup took
// before it had the row: an issuer that is built while its org invalidated
// something since then is returned and not kept.
//
// One lookup builds an issuer at a time, and those that arrive meanwhile
// wait for it. A lookup that waited takes the issuer that was built, kept or
// not, when the build is of its generation and of a row that is not older
// than its own: it would have built the same. Any other builds in its turn,
// as every lookup that waited does after a build that failed.
func (r *Registry) entry(ctx context.Context, g generation, row *model.Issuer) (*issuerEntry, error) {
	id := row.ID.UInt64()
	for {
		if e, ok := r.issuers.Get(id); ok && e.serves(row) {
			return e, nil
		}
		f, builds := r.join(id, g)
		if builds {
			return r.construct(ctx, f, row)
		}
		<-f.done
		if e := f.entry; e != nil && f.g == g && e.serves(row) {
			return e, nil
		}
	}
}

// join returns the build of the issuer in progress, for the lookup to wait
// for, or starts one that the lookup makes (true)
func (r *Registry) join(id uint64, g generation) (*flight, bool) {
	r.flightMu.Lock()
	defer r.flightMu.Unlock()
	if f, ok := r.flights[id]; ok {
		f.waiting++
		return f, false
	}
	f := &flight{
		g:    g,
		done: make(chan struct{}),
	}
	r.flights[id] = f
	return f, true
}

// construct builds the issuer of the row for the lookup that started the
// build, keeps it under the generation of the lookup, and ends the build for
// the lookups that wait: after the issuer is kept, so that a lookup that
// arrives then finds it in memory, and also when the build fails or panics.
func (r *Registry) construct(ctx context.Context, f *flight, row *model.Issuer) (e *issuerEntry, err error) {
	id := row.ID.UInt64()
	defer func() {
		r.flightMu.Lock()
		delete(r.flights, id)
		r.flightMu.Unlock()
		f.entry = e
		close(f.done)
	}()
	// a build may have ended since the lookup looked in memory
	if e, ok := r.issuers.Get(id); ok && e.serves(row) {
		return e, nil
	}
	e, err = r.build(ctx, row)
	if err != nil {
		return nil, err
	}
	keep(r, f.g, r.issuers, id, e, func(cur *issuerEntry) bool {
		return !cur.serves(row)
	})
	return e, nil
}

// serves returns true when the built issuer is the one of the row
func (e *issuerEntry) serves(row *model.Issuer) bool {
	return !newer(row, e.row) && !e.provider.Retired()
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
		row:      row,
		issuer:   issuer,
		allowed:  cfg.AllowedProfiles,
		provider: kp,
	}, nil
}

// responderProfile returns the profile of the delegated OCSP responder that
// the settings of the issuer name, resolved in the scope of the issuer. It is
// read from the DB, as the check of the settings reads it: with an older one in
// memory an issuer that passed the check would not load. It is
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
// replaced profile keeps its ID, so the name is the ID and the version.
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
func invalidateLabel[V any](c *expirable.LRU[scopeKey, V], orgID, projectID xdb.ID, label string) {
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
func createIssuer(cfg *authority.IssuerConfig, certPEM, chainPEM, rootPEM []byte, signer crypto.Signer) (*authority.Issuer, error) {
	crt, err := certutil.ParseFromPEM(certPEM)
	if err != nil {
		return nil, errors.WithMessage(err, "invalid certificate")
	}
	if IsSelfSigned(crt) {
		chainPEM, rootPEM = nil, nil
	}
	return authority.CreateIssuer(cfg, certPEM, chainPEM, rootPEM, signer)
}
