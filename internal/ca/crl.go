package ca

import (
	"context"
	"crypto/rand"
	"crypto/x509"
	"encoding/pem"
	"math/big"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/metricskey"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/authority"
)

const (
	// CrlPEMType is the PEM block type of a CRL
	CrlPEMType = "X509 CRL"

	// crlPageSize is the number of revocations read per query when a CRL is
	// built
	crlPageSize = 1000
	// issuerPageSize is the number of issuers read per query when the due
	// CRLs of a scope are published
	issuerPageSize = 100
	// publishAttempts is the number of times a CRL is signed when another
	// publisher stores a CRL of the issuer first (db.ErrStaleCrlNumber)
	publishAttempts = 2
	// pageRestarts is the number of times that a run takes a page of
	// issuers again, because an invalidation of the registry ended since
	// the page was listed; after that the registry reads the row of an
	// issuer whose page was superseded itself
	pageRestarts = 3
)

// CrlStatuses are the lifecycle statuses of the issuers that publish CRLs:
// an Archived issuer signs no certificate but keeps answering for the ones
// it issued (DESIGN.md section 4.2). They are the statuses that the registry
// builds an issuer from for that use (toAnswer).
var CrlStatuses = []pb.IssuerStatus_Enum{
	pb.IssuerStatus_Active,
	pb.IssuerStatus_Archived,
}

// CrlStateStatuses are the lifecycle statuses of the issuers whose CRL the
// deployment serves, which the summary counts by the state of that CRL:
// the issuers that publish one, and the upstream CAs, whose CRL comes from
// the tier that has their key (ImportCrl)
var CrlStateStatuses = []pb.IssuerStatus_Enum{
	pb.IssuerStatus_Active,
	pb.IssuerStatus_Archived,
	pb.IssuerStatus_External,
}

// CrlPublisher signs and stores the CRLs of the issuers (DESIGN.md section
// 8). The PublishCrls method of the CA service and the crl_renewal task
// share it: a CRL is published when the issuer has none, when the current
// one is within the renewal period of its next update, or on demand. The
// CRL number is the issuer's current number plus one, and db.PublishCrl
// stores the CRL and the number in one transaction, refusing a number that
// is not greater than the issuer's: when another instance publishes first,
// its CRL is kept when it is not due, and otherwise the CRL is signed again
// with the next number.
//
// A CrlPublisher is safe for concurrent use.
type CrlPublisher struct {
	db       db.CaDb
	registry *Registry
}

// NewCrlPublisher returns a publisher over the CA tables and the registry
// that loads the issuers. A publisher without a registry signs nothing: a
// CRL that is due fails, and one that is not due is skipped as usual.
func NewCrlPublisher(caDb db.CaDb, registry *Registry) *CrlPublisher {
	return &CrlPublisher{
		db:       caDb,
		registry: registry,
	}
}

// PublishCrlsRequest selects the issuers whose due CRLs are published: the
// Active and Archived issuers of the scope, as query.ListIssuersRequest
// names it
type PublishCrlsRequest struct {
	// OrgID limits the issuers to the org
	OrgID xdb.ID
	// AllOrgs selects the issuers of every org when OrgID is zero, for the
	// renewal task
	AllOrgs bool
	// ProjectID limits the issuers to the project
	ProjectID xdb.ID
	// ProjectIDs limits the issuers to the org-wide ones and those of the
	// projects; nil applies no project filter
	ProjectIDs []uint64
	// Force publishes the CRLs that are not due
	Force bool
}

// PublishCrlsResult is the outcome of a run over the issuers of a scope
type PublishCrlsResult struct {
	// Crls are the CRLs the run published
	Crls []*model.Crl
	// Skipped is the number of issuers whose CRL was not due, of the issuers
	// whose certificate has expired, and of those that stopped publishing
	// or were deleted after they were listed, when their row is read again
	Skipped int
	// Failed is the number of issuers whose CRL could not be published;
	// every failure is logged
	Failed int
}

// PublishCrls publishes the due CRLs of the Active and Archived issuers of
// the scope, every CRL when forced. An issuer whose certificate has no
// cRLSign key usage (model.Issuer.CrlSign) publishes none and is skipped.
// The issuers are listed in pages, and everything that the run knows of a
// page is of one listing (listPage): the generations of the registry, which
// are taken first, then the rows, then their current CRLs, which are read in
// one query (db.GetCrls). An issuer whose CRL is not due is skipped from the
// settings of its row, before its signer is loaded. The issuers that sign
// are built from the rows of the page, with no read of each row, and no
// issuer is built from a row that an invalidation superseded
// (Registry.issuerListed).
//
// When the org of a row that is due invalidated something since the page was
// listed, and memory has no issuer for the row, the run drops the rest of
// the page and lists a page again after the last issuer that it finished:
// the same listing as every other, so its rows, their CRLs and the
// generations agree, and an issuer that left the status since is not in it.
// That is one list and one read of the current CRLs for an invalidation,
// whatever the number of the rows, and none while the rows that follow are
// not due. A run restarts pageRestarts times at most, wherever in it, so
// that a steady stream of invalidations costs it that number of listings
// and no more: the registry then reads the row of an issuer whose page was
// superseded by its ID, as the row of any caller (Registry.Issuer), one read
// for an issuer that signs, and the run goes on.
//
// An issuer that stopped publishing or is gone when its row is read again is
// skipped. An issuer that fails does not stop the run: the failure is logged
// and counted. The error is a failure to list the issuers or to read their
// CRLs, of the first listing of a page or of a later one; the CRLs published
// before it are in the result.
func (p *CrlPublisher) PublishCrls(ctx context.Context, req *PublishCrlsRequest) (*PublishCrlsResult, error) {
	res := &PublishCrlsResult{}
	// restarts is the number of times that the run listed a page again
	restarts := 0
	for _, status := range CrlStatuses {
		// last is the ID of the issuer that the run finished last, zero for
		// none: the next page begins after it
		var last uint64
		for {
			pg, err := p.listPage(ctx, req, status, last)
			if err != nil {
				return res, err
			}
			finished := true
			for _, row := range pg.rows {
				if !p.publishOne(ctx, pg, row, restarts < pageRestarts, req.Force, res) {
					finished = false
					break
				}
				last = row.ID.UInt64()
			}
			if !finished {
				restarts++
				continue
			}
			if !pg.more {
				break
			}
		}
	}
	return res, nil
}

// issuerPage is a page of the issuers of a run of the publisher as one
// listing gave it: the rows, their current CRLs, and what tells the registry
// how old the rows are. Nothing of it is replaced: a run that needs later
// rows lists a page again (listPage).
type issuerPage struct {
	// listed are the generations of the registry before the rows were read
	listed readings
	// rows are the issuers of the page, newest first
	rows []*model.Issuer
	// current are the current CRLs of the rows by IKID, read after the
	// rows: a CRL is not older than the CRL number of its row
	current map[string]*model.Crl
	// more is true when the listing has issuers after the page
	more bool
}

// listPage lists a page of the issuers of the scope with the status, after
// the issuer with the ID or from the newest one when it is zero, and reads
// their current CRLs in one query. It takes the generations of the registry
// before it lists, and returns a page only when both reads succeeded: the
// error is a failure to list the issuers or to read their CRLs.
func (p *CrlPublisher) listPage(ctx context.Context, req *PublishCrlsRequest, status pb.IssuerStatus_Enum, after uint64) (*issuerPage, error) {
	list := &query.ListIssuersRequest{
		OrgID:      req.OrgID.UInt64(),
		AllOrgs:    req.AllOrgs,
		ProjectID:  req.ProjectID.UInt64(),
		ProjectIDs: req.ProjectIDs,
		Status:     status,
		Limit:      issuerPageSize,
	}
	var err error
	if after != 0 {
		list.Cursor, err = query.ParseCursor(query.EncodeCursor(xdb.NewID(after)))
		if err != nil {
			return nil, errors.WithMessage(err, "unable to list issuers")
		}
	}
	pg := &issuerPage{}
	if p.registry != nil {
		p.registry.readAll(&pg.listed)
	}
	page, err := p.db.ListIssuers(ctx, list)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to list issuers")
	}
	pg.rows = page.Rows
	pg.more = page.HasNextPage
	pg.current, err = p.currentCrls(ctx, pg.rows)
	if err != nil {
		return nil, err
	}
	return pg, nil
}

// currentCrls reads the current CRLs of a page of issuer rows in one query
// and returns them by IKID; an issuer without a CRL has no entry
func (p *CrlPublisher) currentCrls(ctx context.Context, rows []*model.Issuer) (map[string]*model.Crl, error) {
	ikids := make([]string, 0, len(rows))
	for _, row := range rows {
		ikids = append(ikids, row.Skid)
	}
	return crlsByKeyID(ctx, p.db, ikids)
}

// CrlReader reads the CRLs the deployment serves: the CA DB, or the
// transaction of an operation
type CrlReader interface {
	// GetCrls returns the current CRLs of the issuers with the key
	// identifiers, in any order; an issuer without a CRL has none in the
	// result
	GetCrls(ctx context.Context, ikids []string) ([]*model.Crl, error)
}

// crlsByKeyID reads the current CRLs of the key identifiers in one query and
// returns them by IKID; an issuer without a CRL has no entry
func crlsByKeyID(ctx context.Context, reader CrlReader, ikids []string) (map[string]*model.Crl, error) {
	if len(ikids) == 0 {
		return nil, nil
	}
	crls, err := reader.GetCrls(ctx, ikids)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to read current CRLs")
	}
	res := make(map[string]*model.Crl, len(crls))
	for _, crl := range crls {
		res[crl.Ikid] = crl
	}
	return res, nil
}

// CrlCounts reports the issuers that publish CRLs, the Active and Archived
// issuers whose certificate is valid, by the state of their current CRL at
// a time: Issuers is Current, Due, Overdue and Missing together
type CrlCounts struct {
	// Issuers is the number of issuers that publish CRLs
	Issuers int
	// Current is the number of CRLs whose next update is later than the
	// renewal period of their issuer
	Current int
	// Due is the number of CRLs whose next update is within the renewal
	// period of their issuer
	Due int
	// Overdue is the number of CRLs whose next update has passed
	Overdue int
	// Missing is the number of issuers that have published no CRL
	Missing int
}

// CountCrls classifies the CRL states of the issuers that publish CRLs
// (db.CaReadonlyDb.ListCrlStates for CrlStatuses, read with the other
// counts of the summary at one snapshot) at the time: an issuer without a
// CRL is Missing, a CRL whose next update is not after the time is Overdue,
// one within the renewal period of its issuer (as CrlDue judges it) is
// Due, any other is Current. An issuer whose certificate has expired
// publishes no CRL and is not counted. The renewal period comes from the
// settings of the issuer, so an issuer whose config does not parse fails
// the count, as the lists fail on it; a Missing or Overdue CRL needs no
// settings.
func CountCrls(states []*model.CrlState, now time.Time) (*CrlCounts, error) {
	res := &CrlCounts{}
	for _, state := range states {
		if expiredAt(state.NotAfter, now) {
			continue
		}
		res.Issuers++
		switch {
		case state.NextUpdate.IsZero():
			res.Missing++
		case !state.NextUpdate.UTC().After(now):
			res.Overdue++
		default:
			cfg, err := state.GetConfig()
			if err != nil {
				return nil, err
			}
			renewal, err := renewalOf(state.ID, state.Label, cfg)
			if err != nil {
				return nil, err
			}
			if crlDueAt(state.NextUpdate.UTC(), renewal, now) {
				res.Due++
			} else {
				res.Current++
			}
		}
	}
	return res, nil
}

// publishOne publishes the CRL of an issuer of a page of a run when it is
// due, or the run is forced, and records the outcome in the result. It
// returns false, with nothing recorded, when the page is to be listed again
// from this issuer: its CRL is to be signed, an invalidation of its org
// ended since the page was listed, memory has no issuer for the row, and
// the run may restart.
func (p *CrlPublisher) publishOne(ctx context.Context, pg *issuerPage, row *model.Issuer, restart, force bool, res *PublishCrlsResult) bool {
	id := idString(row.ID)
	now := crlTime()
	if !row.CrlSign {
		// its certificate has no cRLSign key usage: another party
		// publishes the CRL its certificates name
		logger.ContextKV(ctx, xlog.DEBUG,
			"status", "crl_skipped",
			"reason", "no_crl_sign",
			"issuer_id", id,
			"issuer", row.Label)
		res.Skipped++
		return true
	}
	if issuerExpired(row, now) {
		logger.ContextKV(ctx, xlog.DEBUG,
			"status", "crl_skipped",
			"reason", "issuer_expired",
			"issuer_id", id,
			"issuer", row.Label,
			"not_after", row.NotAfter.UTC().Format(time.RFC3339))
		res.Skipped++
		return true
	}
	current := pg.current[row.Skid]
	var crl *model.Crl
	published := false
	needed, err := crlNeeded(row, current, force, now)
	if err == nil && needed {
		var issuer *authority.Issuer
		var again bool
		issuer, again, err = p.listedIssuer(ctx, pg, row, restart)
		if again {
			return false
		}
		if err == nil {
			crl, published, err = p.sign(ctx, issuer, row, force, now)
		}
	}
	switch {
	case errors.Is(err, ErrIssuerNotActive), errors.Is(err, ErrIssuerNotFound):
		// it was destroyed or deleted after its page was listed: its row
		// was read again
		logger.ContextKV(ctx, xlog.DEBUG,
			"status", "crl_skipped",
			"reason", "issuer_changed",
			"issuer_id", id,
			"issuer", row.Label)
		res.Skipped++
	case err != nil:
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "publish_crl",
			"issuer_id", id,
			"org_id", idString(row.OrgID),
			"project_id", idString(row.ProjectID),
			"issuer", row.Label,
			"err", err.Error())
		res.Failed++
	case published:
		res.Crls = append(res.Crls, crl)
	default:
		res.Skipped++
	}
	return true
}

// listedIssuer returns the issuer that signs the CRL of a row of a page: the
// one of the row itself while no invalidation of its org ended since the
// page was listed, or the one that memory has for it
// (Registry.issuerListed). Otherwise again is true, with no issuer and no
// error, when the run may restart: the page is listed again. When it may
// not, the row is the row of a caller, and the registry reads it by its ID
// (Registry.Issuer).
func (p *CrlPublisher) listedIssuer(ctx context.Context, pg *issuerPage, row *model.Issuer, restart bool) (issuer *authority.Issuer, again bool, err error) {
	if p.registry == nil {
		return nil, false, errors.WithStack(errNoRegistry)
	}
	issuer, holds, err := p.registry.issuerListed(ctx, row, &pg.listed)
	switch {
	case err != nil:
		return nil, false, err
	case holds:
		return issuer, false, nil
	case restart:
		return nil, true, nil
	}
	issuer, err = p.registry.Issuer(ctx, row)
	return issuer, false, err
}

// PublishCrl signs and stores the CRL of the issuer row when it is due
// (CrlDue with the renewal period of the issuer settings), or when forced,
// and returns the CRL and true. When the current CRL (db.GetCrl) is not due
// it is returned with false. The row must be an Active or Archived issuer
// whose certificate is valid; its CRL number is the current one, so the row
// comes from the DB, not from a cache. An issuer whose certificate has no
// cRLSign key usage is ErrIssuerNoCRLSign, an expired issuer certificate
// ErrIssuerExpired. The caller read the row, so the issuer that signs is the
// one of the row that the registry has or reads by its ID (Registry.Issuer),
// and it is loaded only when a CRL is signed: an issuer that was destroyed
// since the caller read the row is ErrIssuerNotActive, as a row with such a
// status is, and one that was deleted is ErrIssuerNotFound; neither signs a
// CRL.
func (p *CrlPublisher) PublishCrl(ctx context.Context, row *model.Issuer, force bool) (*model.Crl, bool, error) {
	if !toAnswer.allows(row.Status) {
		return nil, false, errors.WithStack(ErrIssuerNotActive)
	}
	if !row.CrlSign {
		return nil, false, errors.WithStack(ErrIssuerNoCRLSign)
	}
	current, err := p.currentCrl(ctx, row.Skid)
	if err != nil {
		return nil, false, err
	}
	now := crlTime()
	if issuerExpired(row, now) {
		return nil, false, errors.WithStack(ErrIssuerExpired)
	}
	needed, err := crlNeeded(row, current, force, now)
	if err != nil {
		return nil, false, err
	}
	if !needed {
		return current, false, nil
	}
	if p.registry == nil {
		return nil, false, errors.WithStack(errNoRegistry)
	}
	issuer, err := p.registry.Issuer(ctx, row)
	if err != nil {
		return nil, false, err
	}
	return p.sign(ctx, issuer, row, force, now)
}

// errNoRegistry is the failure of a publisher without a registry to sign a
// CRL that is due
var errNoRegistry = errors.New("CRL publisher has no registry to load the issuer")

// crlTime returns the time of a publication: the time of the update of the
// CRL that it signs, and the time that its issuer and its current CRL are
// judged at
func crlTime() time.Time {
	return time.Now().UTC().Truncate(time.Second)
}

// crlNeeded reports whether a CRL of the issuer row is to be signed at the
// time: the publication is forced, or the current CRL is due by the renewal
// period of the settings of the row (CrlDue). The error is the one of
// settings that do not parse.
func crlNeeded(row *model.Issuer, current *model.Crl, force bool, now time.Time) (bool, error) {
	renewal, err := crlRenewal(row)
	if err != nil {
		return false, err
	}
	return force || CrlDue(current, renewal, now), nil
}

// sign signs the CRL of the issuer row with the issuer and stores it, and
// returns the CRL and true: for a row whose CRL the caller found to be
// needed (crlNeeded).
//
// When another publisher stores a CRL of the issuer first, the publication
// begins anew, once, from what the DB has then, in this order. The registry
// reads the row again, under the generation of its org
// (Registry.issuerRow): an issuer that was deleted is ErrIssuerNotFound, as
// it is when it was deleted before its CRL is stored, and one that no
// longer publishes is ErrIssuerNotActive. The current CRL is read after the
// row. When that CRL is not due by the settings of the row that was read,
// and the publication is not forced, it is returned with false: the CRL of
// the other publisher is the one, and no signer is loaded for it. Only
// otherwise the issuer of the row that was read is resolved
// (Registry.issuerAt), and it signs the CRL with the next number: not the
// issuer that was loaded before, whose row may be older than that read.
func (p *CrlPublisher) sign(ctx context.Context, issuer *authority.Issuer, row *model.Issuer, force bool, now time.Time) (*model.Crl, bool, error) {
	for attempt := 1; ; attempt++ {
		crl, entries, err := p.buildCrl(ctx, issuer, row, row.CrlNumber+1, now)
		if err != nil {
			metricskey.CAFailPublishCrl.IncrCounter(1, row.Label)
			return nil, false, err
		}
		stored, err := p.db.PublishCrl(ctx, crl)
		if err == nil {
			metricskey.CACrlPublished.IncrCounter(1, row.Label)
			logger.ContextKV(ctx, xlog.NOTICE,
				"status", "crl_published",
				"issuer_id", idString(row.ID),
				"org_id", idString(stored.OrgID),
				"project_id", idString(stored.ProjectID),
				"issuer", row.Label,
				"ikid", stored.Ikid,
				"crl_number", stored.CrlNumber,
				"entries", entries,
				"next_update", stored.NextUpdate.UTC().Format(time.RFC3339))
			return stored, true, nil
		}
		if db.IsNotFound(err) {
			// the DB has no issuer to give the number to: it was deleted
			// after its row was read
			return nil, false, errors.WithStack(ErrIssuerNotFound)
		}
		if !errors.Is(err, db.ErrStaleCrlNumber) || attempt >= publishAttempts {
			metricskey.CAFailPublishCrl.IncrCounter(1, row.Label)
			return nil, false, errors.WithMessagef(err, "unable to publish CRL of issuer %s", idString(row.ID))
		}
		// another publisher stored a CRL of the issuer first: continue
		// from its number, unless its CRL makes this one needless
		logger.ContextKV(ctx, xlog.DEBUG,
			"status", "crl_number_stale",
			"issuer_id", idString(row.ID),
			"crl_number", crl.CrlNumber)
		var at reading
		row, at, err = p.registry.issuerRow(ctx, row)
		if err != nil {
			return nil, false, err
		}
		current, err := p.currentCrl(ctx, row.Skid)
		if err != nil {
			return nil, false, err
		}
		needed, err := crlNeeded(row, current, force, now)
		if err != nil {
			return nil, false, err
		}
		if !needed {
			return current, false, nil
		}
		issuer, err = p.registry.issuerAt(ctx, row, at)
		if err != nil {
			return nil, false, err
		}
	}
}

// crlRenewal returns the CRL renewal period of the settings of the issuer
// row, as the registry configures the issuer: the value of the row, or the
// authority default
func crlRenewal(row *model.Issuer) (time.Duration, error) {
	cfg, err := row.GetConfig()
	if err != nil {
		return 0, err
	}
	return renewalOf(row.ID, row.Label, cfg)
}

// renewalOf returns the CRL renewal period of the settings of the issuer
// with the ID and label: the value of the settings, or the authority
// default
func renewalOf(id xdb.ID, label string, cfg *pb.IssuerConfig) (time.Duration, error) {
	acfg, err := pbconv.IssuerConfigFromPb(label, cfg)
	if err != nil {
		return 0, errors.WithMessagef(err, "invalid config of issuer %s", idString(id))
	}
	return acfg.AIA.GetCRLRenewal(), nil
}

// buildCrl signs the CRL of the issuer with the number at the time and
// returns the row for db.PublishCrl, not stored, with the number of its
// entries: the revocations of the certificates of the issuer that are still
// valid at the time, with their reason codes. The CRL is valid for the CRL
// expiry of the issuer settings, capped at the expiry of the issuer
// certificate. A CRL that the certificate of the issuer does not verify is
// not returned (checkCrlSignature).
func (p *CrlPublisher) buildCrl(ctx context.Context, issuer *authority.Issuer, row *model.Issuer, number int64, now time.Time) (*model.Crl, int, error) {
	entries, err := p.crlEntries(ctx, row.Skid, now)
	if err != nil {
		return nil, 0, err
	}
	cert := issuer.Bundle().Cert
	nextUpdate := now.Add(issuer.CrlExpiry())
	if nextUpdate.After(cert.NotAfter) {
		nextUpdate = cert.NotAfter.UTC()
	}
	if !nextUpdate.After(now) {
		return nil, 0, errors.WithStack(ErrIssuerExpired)
	}
	template := &x509.RevocationList{
		Number:                    big.NewInt(number),
		ThisUpdate:                now,
		NextUpdate:                nextUpdate,
		RevokedCertificateEntries: entries,
	}
	der, err := x509.CreateRevocationList(rand.Reader, template, cert, issuer.Signer())
	if err != nil {
		return nil, 0, errors.WithMessagef(err, "unable to sign CRL of issuer %s", idString(row.ID))
	}
	err = checkCrlSignature(der, cert)
	if err != nil {
		return nil, 0, errors.WithMessagef(err, "CRL of issuer %s", idString(row.ID))
	}
	return &model.Crl{
		OrgID:      row.OrgID,
		ProjectID:  row.ProjectID,
		IssuerID:   row.ID,
		Ikid:       row.Skid,
		CrlNumber:  number,
		ThisUpdate: xdb.UTC(now),
		NextUpdate: xdb.UTC(nextUpdate),
		Issuer:     row.Subject,
		Pem:        string(pem.EncodeToMemory(&pem.Block{Type: CrlPEMType, Bytes: der})),
	}, len(entries), nil
}

// checkCrlSignature verifies a CRL that was just signed with the key of the
// certificate of its issuer; a CRL that it does not verify is
// ErrKeyNotOfCertificate. The build of an issuer compares the key of its
// signer with its certificate (createIssuer), and an issuer in memory keeps
// that signer: one that signs by a reference signs with another key when the
// reference comes to give one, and the standard library checks a signature
// with the public key that the signer has, not with the certificate.
func checkCrlSignature(der []byte, cert *x509.Certificate) error {
	list, err := x509.ParseRevocationList(der)
	if err != nil {
		return errors.WithMessage(err, "unable to parse the signed CRL")
	}
	err = cert.CheckSignature(list.SignatureAlgorithm, list.RawTBSRevocationList, list.Signature)
	if err != nil {
		return errors.Wrapf(ErrKeyNotOfCertificate, "the signature does not verify: %s", err.Error())
	}
	return nil
}

// crlEntries lists the revocations of the issuer whose certificate is valid
// at the time, a page at a time, as CRL entries
func (p *CrlPublisher) crlEntries(ctx context.Context, ikid string, now time.Time) ([]x509.RevocationListEntry, error) {
	var entries []x509.RevocationListEntry
	var cursor query.Cursor
	for {
		page, err := p.db.ListRevoked(ctx, &query.ListRevokedRequest{
			AllOrgs:    true,
			IKID:       ikid,
			ValidAfter: &now,
			Limit:      crlPageSize,
			Cursor:     cursor,
		})
		if err != nil {
			return nil, errors.WithMessage(err, "unable to list revoked certificates")
		}
		for _, r := range page.Rows {
			serial, ok := new(big.Int).SetString(r.SerialNumber, 10)
			if !ok {
				return nil, errors.Errorf("invalid serial number %q of revoked certificate %s", r.SerialNumber, idString(r.CertificateID))
			}
			entries = append(entries, x509.RevocationListEntry{
				SerialNumber:   serial,
				RevocationTime: r.RevokedAt.UTC(),
				ReasonCode:     int(r.Reason),
			})
		}
		if !page.HasNextPage {
			return entries, nil
		}
		cursor, err = query.ParseCursor(page.Cursor)
		if err != nil {
			return nil, errors.WithMessage(err, "unable to list revoked certificates")
		}
	}
}

// currentCrl returns the current CRL of the issuer, or nil when it has none
func (p *CrlPublisher) currentCrl(ctx context.Context, ikid string) (*model.Crl, error) {
	crl, err := p.db.GetCrl(ctx, ikid)
	if err != nil {
		if db.IsNotFound(err) {
			return nil, nil
		}
		return nil, errors.WithMessage(err, "unable to read current CRL")
	}
	return crl, nil
}

// CrlDue reports whether a CRL must be published at the time: the issuer
// has none, or the next update of the current one is within the renewal
// period
func CrlDue(current *model.Crl, renewal time.Duration, now time.Time) bool {
	return current == nil || crlDueAt(current.NextUpdate.UTC(), renewal, now)
}

// crlDueAt reports whether a CRL with the next update must be published at
// the time: the next update is within the renewal period
func crlDueAt(nextUpdate time.Time, renewal time.Duration, now time.Time) bool {
	return !nextUpdate.After(now.Add(renewal))
}

// issuerExpired reports whether the certificate of the issuer row is no
// longer valid at the time
func issuerExpired(row *model.Issuer, now time.Time) bool {
	return expiredAt(row.NotAfter, now)
}

// expiredAt reports whether a validity that ends at the time, when set, has
// ended at now
func expiredAt(notAfter xdb.Time, now time.Time) bool {
	return !notAfter.IsZero() && !notAfter.UTC().After(now)
}
