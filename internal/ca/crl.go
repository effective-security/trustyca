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
// the CRL is signed again with the next number.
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
	// after they were listed
	Skipped int
	// Failed is the number of issuers whose CRL could not be published;
	// every failure is logged
	Failed int
}

// PublishCrls publishes the due CRLs of the Active and Archived issuers of
// the scope, every CRL when forced. An issuer whose certificate has no
// cRLSign key usage (model.Issuer.CrlSign) publishes none and is skipped.
// The current CRLs of a page of issuers are read in one query (db.GetCrls),
// and an issuer whose CRL is not due is skipped from the settings of its
// row, before its signer is loaded. The issuers that sign are built from
// the rows of the page, with no read of each row: the generations of the
// registry are taken before the page is listed, and a row is read again only
// when its org invalidated something since, so that no issuer is built from
// a row that an invalidation superseded (Registry.issuerListed). An issuer
// that stopped publishing or is gone since its page was listed is skipped.
// An issuer that fails does not stop the run: the failure is logged and
// counted. The error is a failure to list the issuers or to read their
// CRLs; the CRLs published before it are in the result.
func (p *CrlPublisher) PublishCrls(ctx context.Context, req *PublishCrlsRequest) (*PublishCrlsResult, error) {
	res := &PublishCrlsResult{}
	// listed are the generations of the registry before a page is listed
	var listed readings
	for _, status := range CrlStatuses {
		var cursor query.Cursor
		for {
			if p.registry != nil {
				p.registry.readAll(&listed)
			}
			page, err := p.db.ListIssuers(ctx, &query.ListIssuersRequest{
				OrgID:      req.OrgID.UInt64(),
				AllOrgs:    req.AllOrgs,
				ProjectID:  req.ProjectID.UInt64(),
				ProjectIDs: req.ProjectIDs,
				Status:     status,
				Limit:      issuerPageSize,
				Cursor:     cursor,
			})
			if err != nil {
				return res, errors.WithMessage(err, "unable to list issuers")
			}
			current, err := p.currentCrls(ctx, page.Rows)
			if err != nil {
				return res, err
			}
			for _, row := range page.Rows {
				p.publishOne(ctx, row, &listed, current[row.Skid], req.Force, res)
			}
			if !page.HasNextPage {
				break
			}
			cursor, err = query.ParseCursor(page.Cursor)
			if err != nil {
				return res, errors.WithMessage(err, "unable to list issuers")
			}
		}
	}
	return res, nil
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

// publishOne publishes the CRL of one issuer of a run, given the row of its
// page, the generations that were taken before the page was listed and its
// current CRL, and records the outcome in the result
func (p *CrlPublisher) publishOne(ctx context.Context, row *model.Issuer, listed *readings, current *model.Crl, force bool, res *PublishCrlsResult) {
	id := idString(row.ID)
	if !row.CrlSign {
		// its certificate has no cRLSign key usage: another party
		// publishes the CRL its certificates name
		logger.ContextKV(ctx, xlog.DEBUG,
			"status", "crl_skipped",
			"reason", "no_crl_sign",
			"issuer_id", id,
			"issuer", row.Label)
		res.Skipped++
		return
	}
	if issuerExpired(row, time.Now()) {
		logger.ContextKV(ctx, xlog.DEBUG,
			"status", "crl_skipped",
			"reason", "issuer_expired",
			"issuer_id", id,
			"issuer", row.Label,
			"not_after", row.NotAfter.UTC().Format(time.RFC3339))
		res.Skipped++
		return
	}
	crl, published, err := p.publish(ctx, row, listed, current, force)
	switch {
	case errors.Is(err, ErrIssuerNotActive), errors.Is(err, ErrIssuerNotFound):
		// it was destroyed or deleted after its page was listed: the
		// registry read its row again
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
}

// PublishCrl signs and stores the CRL of the issuer row when it is due
// (CrlDue with the renewal period of the issuer settings), or when forced,
// and returns the CRL and true. When the current CRL (db.GetCrl) is not due
// it is returned with false. The row must be an Active or Archived issuer
// whose certificate is valid; its CRL number is the current one, so the row
// comes from the DB, not from a cache. The caller read it, so the issuer
// that signs is the one of the row that the registry has or reads by its ID
// (Registry.Issuer): an issuer that was destroyed since the caller read the
// row is ErrIssuerNotActive, as a row with such a status is, and one that
// was deleted is ErrIssuerNotFound; neither signs a CRL.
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
	return p.publish(ctx, row, nil, current, force)
}

// publish signs and stores the CRL of the issuer row when the current one
// is due or the publish is forced, and returns the CRL and true; otherwise
// it returns the current CRL with false. An issuer whose certificate has no
// cRLSign key usage is ErrIssuerNoCRLSign, an expired issuer certificate
// ErrIssuerExpired. The renewal period comes from the settings of the row,
// so the issuer and its key are loaded through the registry only when a
// CRL is signed: from the row itself when the publisher listed it after it
// took the generations listed and its org invalidated nothing since, and
// otherwise, as for a row that a caller read (listed is nil), as the
// registry has or reads it. When another publisher stores a CRL of the
// issuer first, the row and its CRL are read again and the CRL signed with
// the next number, once: a row that no longer publishes then is
// ErrIssuerNotActive.
func (p *CrlPublisher) publish(ctx context.Context, row *model.Issuer, listed *readings, current *model.Crl, force bool) (*model.Crl, bool, error) {
	now := time.Now().UTC().Truncate(time.Second)
	if !row.CrlSign {
		return nil, false, errors.WithStack(ErrIssuerNoCRLSign)
	}
	if issuerExpired(row, now) {
		return nil, false, errors.WithStack(ErrIssuerExpired)
	}
	renewal, err := crlRenewal(row)
	if err != nil {
		return nil, false, err
	}
	if !force && !CrlDue(current, renewal, now) {
		return current, false, nil
	}
	if p.registry == nil {
		return nil, false, errors.New("CRL publisher has no registry to load the issuer")
	}
	var issuer *authority.Issuer
	if listed != nil {
		issuer, err = p.registry.issuerListed(ctx, row, listed)
	} else {
		issuer, err = p.registry.Issuer(ctx, row)
	}
	if err != nil {
		return nil, false, err
	}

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
		row, err = p.db.GetIssuer(ctx, row.ID.UInt64())
		if err != nil {
			return nil, false, errors.WithMessage(err, "unable to read issuer")
		}
		if !toAnswer.allows(row.Status) {
			return nil, false, errors.WithStack(ErrIssuerNotActive)
		}
		current, err = p.currentCrl(ctx, row.Skid)
		if err != nil {
			return nil, false, err
		}
		if !force && !CrlDue(current, renewal, now) {
			return current, false, nil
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
// certificate.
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
