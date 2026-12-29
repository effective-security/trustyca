package pgsql

import (
	"context"
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"strings"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/db/schema"
	"github.com/effective-security/xdb"
	"github.com/lib/pq"
)

var (
	// ErrUpstreamCertificate is returned by RegisterUpstreamIssuers when
	// an org has the upstream CA with another certificate: the deployment
	// keeps one certificate for a key and for a key identifier, the one it
	// serves. A certificate that names the key by another identifier, as one
	// that was issued again with another method, is another certificate.
	ErrUpstreamCertificate = errors.New("another certificate is registered for the key or the key identifier of the upstream CA")
	// ErrIssuerKeyConflict is returned when a key, or a key identifier,
	// would be both the one of an issuer with its key in the deployment and
	// the one of an upstream CA: by RegisterIssuer and ActivateIssuer for an
	// issuer whose key or key identifier an org has as an upstream CA, and
	// by ImportCrl for a CA whose key the deployment has, which publishes
	// its CRL
	ErrIssuerKeyConflict = errors.New("the key or the key identifier is registered both for an issuer with its key and for an upstream CA")
	// ErrFormerUpstream is returned by RegisterIssuer and ActivateIssuer for
	// an issuer whose key identifier was the one of an upstream CA with an
	// imported CRL, when no org has that CA any more: the CRL the deployment
	// would publish for it starts again, without the number and the
	// revocations of the imported one
	ErrFormerUpstream = errors.New("the key identifier is the one of a former upstream CA with an imported crl")
	// ErrIssuerInUse is returned by DeleteUpstreamIssuer when an issuer of
	// the org is under the upstream CA
	ErrIssuerInUse = errors.New("an issuer of the org is under the upstream CA")
)

// StaleCrlError is the ErrStaleCrlNumber of ImportCrl, with the last CRL
// that was imported for the upstream CA, which the refused one is not newer
// than
type StaleCrlError struct {
	// CrlNumber is the number of the last CRL
	CrlNumber int64
	// ThisUpdate is the time the last CRL was issued
	ThisUpdate xdb.Time
}

// Error returns the message of ErrStaleCrlNumber
func (e *StaleCrlError) Error() string {
	return ErrStaleCrlNumber.Error()
}

// Unwrap returns ErrStaleCrlNumber
func (e *StaleCrlError) Unwrap() error {
	return ErrStaleCrlNumber
}

// underStatuses are the statuses of the issuers that hold an upstream CA in
// place: the ones whose certificates are still answered for, and the
// upstream CAs between them and it
var underStatuses = pq.Int32Array{
	int32(pb.IssuerStatus_Active),
	int32(pb.IssuerStatus_Archived),
	int32(pb.IssuerStatus_External),
}

// issuerKeyUse says what the rows of a key identifier are
type issuerKeyUse struct {
	// holders is the number of issuers with the key in the deployment
	holders int64
	// upstream is the number of rows orgs have of it as an upstream CA
	upstream int64
	// others is the number of those rows with another certificate
	others int64
}

// lockIssuerKeys holds the locks of the key identifiers and of the keys
// (spki_sha256) of the rows until the transaction of the provider ends. The
// locks are taken in one order whatever the order of the rows: the key
// identifiers first, then the keys, each in the order of its values, so two
// transactions that take the locks of the same rows do not wait for each
// other. That holds for the first locks of a transaction: one that needs the
// locks of more rows later takes them all at first (LockIssuerKeys). A lock
// that the transaction has is taken again at no cost.
func (p *Provider) lockIssuerKeys(ctx context.Context, rows ...*model.Issuer) error {
	skids := make([]string, len(rows))
	spkis := make([]string, len(rows))
	for i, m := range rows {
		skids[i], spkis[i] = m.Skid, m.SpkiSha256
	}
	for _, locks := range []struct {
		q      string
		values []string
	}{
		{
			q:      query.LockIssuerKey(),
			values: skids,
		},
		{
			q:      query.LockIssuerSpki(),
			values: spkis,
		},
	} {
		slices.Sort(locks.values)
		for _, value := range slices.Compact(locks.values) {
			_, err := p.ExecContext(ctx, locks.q, value)
			if err != nil {
				return errors.WithMessage(err, "unable to lock key")
			}
		}
	}
	return nil
}

// LockIssuerKeys holds the locks of the key identifiers and of the keys of
// the rows until the transaction of the provider ends. An operation that
// registers an issuer and the CAs above it takes the locks of all of them
// here, before the first one is registered: RegisterIssuer, ActivateIssuer
// and RegisterUpstreamIssuers each take the locks of their own rows in the
// one order (lockIssuerKeys), and taken apart the key of the issuer is held
// when the key identifiers of the CAs above it are asked for, which is the
// other order. Two operations that need the same keys, as the ones of a CA
// and of a CA below it whose chain names its key by another identifier,
// would then wait for each other until the database ends one of them. It
// fails outside a transaction, where the locks would be released at once.
func (p *Provider) LockIssuerKeys(ctx context.Context, rows []*model.Issuer) error {
	if p.tx == nil {
		return errors.New("the locks of issuer keys are held by a transaction")
	}
	return p.lockIssuerKeys(ctx, rows...)
}

// lockIssuerKey holds the locks of the key identifier and of the key of the
// row until the transaction of the provider ends and returns what the rows
// of the key are: the ones with the identifier and the ones with the key
// under another identifier, compared with the SHA-256 of a certificate
func (p *Provider) lockIssuerKey(ctx context.Context, m *model.Issuer, sha256 string) (*issuerKeyUse, error) {
	err := p.lockIssuerKeys(ctx, m)
	if err != nil {
		return nil, err
	}
	var use issuerKeyUse
	err = p.QueryRowContext(ctx, query.GetIssuerKeyUse(), m.Skid, sha256, m.SpkiSha256).Scan(&use.holders, &use.upstream, &use.others)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to read the issuers of the key")
	}
	return &use, nil
}

// checkIssuerKey holds the locks of the key identifier and of the key of an
// issuer that has its key in the deployment, and refuses one that an org has
// as an upstream CA, under that identifier or another, with
// ErrIssuerKeyConflict: the deployment would publish its CRL and import it.
// A key identifier that no org has any more, of which a CRL was imported, is
// refused with ErrFormerUpstream: the deployment knows the number of that
// CRL and not what it revoked, so it cannot publish the next one.
func (p *Provider) checkIssuerKey(ctx context.Context, m *model.Issuer) error {
	use, err := p.lockIssuerKey(ctx, m, "")
	if err != nil {
		return err
	}
	if use.upstream > 0 {
		return errors.WithStack(ErrIssuerKeyConflict)
	}
	last, err := p.getLastCrl(ctx, m.Skid)
	if err != nil {
		return err
	}
	if last != nil {
		return errors.WithStack(ErrFormerUpstream)
	}
	return nil
}

// getLastCrl returns the record of the last CRL that was imported for an
// upstream CA, served or not, or nil when none was
func (p *Provider) getLastCrl(ctx context.Context, ikid string) (*model.LastCrl, error) {
	q, _ := query.GetLastCrl()
	last, err := xdb.QueryRow[model.LastCrl](ctx, p, q, ikid)
	if err != nil {
		if query.IsNotFound(err) {
			return nil, nil
		}
		return nil, errors.WithMessage(err, "unable to read the last crl of the upstream CA")
	}
	return last, nil
}

// RegisterUpstreamIssuers stores the upstream CAs of an org: the CAs above
// one of its issuers whose keys are not in the deployment, as External rows.
// It joins the transaction of the caller, so the rows commit with the
// issuer they are above (WithAuthorityTx), and returns the rows it
// inserted. A CA is skipped when the org has its row, or when an issuer of
// the deployment has the key identifier: that issuer answers for it. Orgs
// under the same upstream CA have a row each with the same certificate:
// another certificate for a key identifier that is registered fails with
// ErrUpstreamCertificate, and nothing is stored.
func (p *Provider) RegisterUpstreamIssuers(ctx context.Context, rows []*model.Issuer) ([]*model.Issuer, error) {
	if len(rows) == 0 {
		return nil, nil
	}
	list := make([]*model.Issuer, len(rows))
	for i, m := range rows {
		im := *m
		if im.Status != pb.IssuerStatus_External {
			return nil, errors.New("invalid issuer status: an upstream CA is External")
		}
		if im.ID.IsZero() {
			im.ID = p.NextID()
		}
		err := validateRow(&im)
		if err != nil {
			return nil, errors.WithStack(err)
		}
		list[i] = &im
	}
	// the locks are taken in one order, whatever the order of the chains
	slices.SortFunc(list, func(a, b *model.Issuer) int {
		return strings.Compare(a.Skid, b.Skid)
	})

	defer DbMeasureSince(time.Now())

	return withAuthorityWrite(ctx, p, func(tx *Provider) ([]*model.Issuer, error) {
		// every lock before the first row is read: the key of one row may
		// sort after the key identifier of the next
		err := tx.lockIssuerKeys(ctx, list...)
		if err != nil {
			return nil, err
		}
		var res []*model.Issuer
		for _, im := range list {
			row, err := tx.registerUpstreamIssuer(ctx, im)
			if err != nil {
				return nil, err
			}
			if row != nil {
				res = append(res, row)
			}
		}
		return res, nil
	})
}

// registerUpstreamIssuer inserts the validated row of an upstream CA in the
// transaction of the provider; nil is returned when it is skipped
func (p *Provider) registerUpstreamIssuer(ctx context.Context, im *model.Issuer) (*model.Issuer, error) {
	use, err := p.lockIssuerKey(ctx, im, im.Sha256)
	if err != nil {
		return nil, err
	}
	if use.holders > 0 {
		return nil, nil
	}
	if use.others > 0 {
		return nil, errors.WithStack(ErrUpstreamCertificate)
	}

	q, name := query.RegisterUpstreamIssuer()
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Issuer](ctx, p, q,
		im.ID,
		im.OrgID,
		im.ProjectID,
		im.Label,
		im.Type,
		im.Status,
		im.ParentID,
		im.Skid,
		im.SpkiSha256,
		im.Ikid,
		im.SerialNumber,
		im.Subject,
		im.Issuer,
		im.Sha256,
		im.NotBefore,
		im.NotAfter,
		im.Pem,
		im.ChainPem,
		im.RootPem,
		im.CsrPem,
		im.KeyProviderID,
		im.KeyProvider,
		im.KeyID,
		im.KeyProtected,
		im.Config,
		im.CrlNumber,
		im.CrlSign,
	)
	if err != nil {
		if query.IsNotFound(err) {
			// the org has the row
			return nil, nil
		}
		p.CheckErrIDConflict(ctx, err, im.ID.UInt64())
		return nil, err
	}
	// the CRL another org imported is the CRL of this row too
	sync, err := p.ExecContext(ctx, query.SyncUpstreamCrlNumber(), res.ID)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to set the crl number of the upstream CA")
	}
	n, err := sync.RowsAffected()
	if err != nil {
		return nil, errors.WithStack(err)
	}
	if n > 0 {
		return p.GetIssuer(ctx, res.ID.UInt64())
	}
	return res, nil
}

// GetOrgIssuerBySKID returns the issuer of the org with the Subject Key
// Identifier: the issuer with the key, or the row the org has of an
// upstream CA. GetIssuerBySKID finds the issuer of any org.
func (p *Provider) GetOrgIssuerBySKID(ctx context.Context, orgID uint64, skid string) (*model.Issuer, error) {
	err := query.CheckOrg(orgID)
	if err != nil {
		return nil, err
	}
	q, name := query.GetOrgIssuerBySKID()
	defer DbMeasureQuerySince(name, time.Now())

	res, err := xdb.QueryRow[model.Issuer](ctx, p, q, orgID, skid)
	if err != nil {
		return nil, query.NotFound(err, schema.IssuerTableInfo.Name, skid)
	}
	return res, nil
}

// ListSignedIssuers lists the issuers of every org that name the CA of the
// request, newest first, by the serial numbers of their certificates, and
// that were not reported for the CRL of the request: the certificate and the
// place of each, never a key column
func (p *Provider) ListSignedIssuers(ctx context.Context, req *query.ListSignedIssuersRequest) (*model.SignedIssuerResult, error) {
	err := xdb.Validate(req)
	if err != nil {
		return nil, err
	}
	qp := req.QueryParams()
	q, name := query.ListSignedIssuers(qp)
	defer DbMeasureQuerySince(name, time.Now())

	var rs model.SignedIssuerResult
	err = xdb.ExecuteQueryWithCursor(ctx, p, signedIssuerCursor, &rs, q, qp)
	if err != nil {
		return nil, err
	}
	return &rs, nil
}

// signedIssuerCursor returns the cursor of the page after the row
func signedIssuerCursor(last *model.SignedIssuer) string {
	return query.EncodeCursor(last.ID)
}

// ReportRevokedIssuer records the event that tells the org of an issuer that
// the CRL of the CA above it lists the issuer, and the number of that CRL, in
// one transaction. It returns false, and records nothing, when the issuer was
// reported for that CRL or a later one, or has none of the statuses of the
// request any more: of the callers that report one CRL at once, one records
// the event.
func (p *Provider) ReportRevokedIssuer(ctx context.Context, req *query.ReportRevokedIssuerRequest, evt *model.Event) (bool, error) {
	err := xdb.Validate(req)
	if err != nil {
		return false, err
	}
	if evt == nil {
		return false, errors.New("event is required")
	}

	defer DbMeasureSince(time.Now())

	return withAuthorityWrite(ctx, p, func(tx *Provider) (bool, error) {
		current, err := tx.lockCurrentCrl(ctx, req.Crl)
		if err != nil || !current {
			return false, err
		}
		res, err := tx.ExecContext(ctx, query.SetRevocationReport(), req.IssuerID, req.Crl.CrlNumber, req.StatusesArg())
		if err != nil {
			return false, errors.WithMessage(err, "unable to record the revocation report")
		}
		n, err := res.RowsAffected()
		if err != nil {
			return false, errors.WithStack(err)
		}
		if n == 0 {
			return false, nil
		}
		_, err = tx.CreateEvent(ctx, evt)
		if err != nil {
			return false, errors.WithMessage(err, "unable to record event")
		}
		return true, nil
	})
}

// lockCurrentCrl holds the lock of the key identifier of an upstream CA, as
// an import does, and tells whether the import of the CRL is still the one
// the deployment serves
func (p *Provider) lockCurrentCrl(ctx context.Context, crl query.StoredCrl) (bool, error) {
	_, err := p.ExecContext(ctx, query.LockIssuerKey(), crl.Ikid)
	if err != nil {
		return false, errors.WithMessage(err, "unable to lock key identifier")
	}
	var current bool
	err = p.QueryRowContext(ctx, query.IsCurrentCrl(), crl.Ikid, crl.ID, crl.CrlNumber).Scan(&current)
	if err != nil {
		return false, errors.WithMessage(err, "unable to read current crl")
	}
	return current, nil
}

// ListUnreportedCrls returns a page of the stored CRLs of the upstream CAs of
// every org whose report is not complete, newest first
func (p *Provider) ListUnreportedCrls(ctx context.Context, req *query.ListUnreportedCrlsRequest) (*model.UnreportedCrlResult, error) {
	qp := req.QueryParams()
	q, name := query.ListUnreportedCrls(qp)
	defer DbMeasureQuerySince(name, time.Now())

	var rs model.UnreportedCrlResult
	err := xdb.ExecuteQueryWithCursor(ctx, p, unreportedCrlCursor, &rs, q, qp)
	if err != nil {
		return nil, err
	}
	return &rs, nil
}

// unreportedCrlCursor returns the cursor of the page after a CRL
func unreportedCrlCursor(last *model.UnreportedCrl) string {
	return query.EncodeCursor(last.ID)
}

// SetCrlReported records that the report of a CRL of an upstream CA is
// complete, unless another import replaced the CRL: that one has its own
func (p *Provider) SetCrlReported(ctx context.Context, crl query.StoredCrl) error {
	err := crl.Validate()
	if err != nil {
		return err
	}

	defer DbMeasureSince(time.Now())

	_, err = withAuthorityWrite(ctx, p, func(tx *Provider) (bool, error) {
		current, err := tx.lockCurrentCrl(ctx, crl)
		if err != nil || !current {
			return false, err
		}
		_, err = tx.ExecContext(ctx, query.SetCrlReported(), crl.Ikid, crl.CrlNumber)
		if err != nil {
			return false, errors.WithMessage(err, "unable to record that the crl is reported")
		}
		return true, nil
	})
	return err
}

// DeleteUpstreamIssuer deletes the row an org has of an upstream CA and
// returns it. The row is reported as not found when it does not exist, is
// not External or is not of the org. While an Active or Archived issuer of
// the org, or the row of another upstream CA, names it as its issuer, it
// stays: ErrIssuerInUse. The CRL goes with the last row of the upstream CA:
// when another org has one, the CRL is given to its oldest row first, so
// that org keeps what the deployment serves. Its number, its time and
// its digest stay (last_crl), for the org that comes under the CA next.
func (p *Provider) DeleteUpstreamIssuer(ctx context.Context, orgID, id uint64) (*model.Issuer, error) {
	err := query.CheckOrg(orgID)
	if err != nil {
		return nil, err
	}

	defer DbMeasureSince(time.Now())

	return withAuthorityWrite(ctx, p, func(tx *Provider) (*model.Issuer, error) {
		q, _ := query.GetUpstreamIssuer()
		row, err := xdb.QueryRow[model.Issuer](ctx, tx, q, id, orgID)
		if err != nil {
			return nil, query.NotFound(err, schema.IssuerTableInfo.Name, id)
		}
		_, err = tx.lockIssuerKey(ctx, row, row.Sha256)
		if err != nil {
			return nil, err
		}
		var under int64
		err = tx.QueryRowContext(ctx, query.CountIssuersUnder(), orgID, row.Skid, id, underStatuses, strings.TrimSpace(row.Pem)).Scan(&under)
		if err != nil {
			return nil, errors.WithMessage(err, "unable to count the issuers under the upstream CA")
		}
		if under > 0 {
			return nil, errors.WithStack(ErrIssuerInUse)
		}

		q, _ = query.GetNextUpstreamIssuer()
		next, err := xdb.QueryRow[model.Issuer](ctx, tx, q, row.Skid, id)
		switch {
		case err == nil:
			_, err = tx.ExecContext(ctx, query.MoveCrl(), next.ID, next.OrgID, next.ProjectID, row.Skid, id)
			if err != nil {
				return nil, errors.WithMessage(err, "unable to move the crl of the upstream CA")
			}
		case !query.IsNotFound(err):
			return nil, errors.WithMessage(err, "unable to find the upstream CA of another org")
		}

		q, name := query.DeleteIssuerByStatus()
		defer DbMeasureQuerySince(name, time.Now())

		res, err := xdb.QueryRow[model.Issuer](ctx, tx, q, id, pb.IssuerStatus_External, orgID)
		if err != nil {
			return nil, query.NotFound(err, schema.IssuerTableInfo.Name, id)
		}
		return res, nil
	})
}

// ImportCrl stores the CRL of an upstream CA, which the tier that has its
// key signed, as the CRL the deployment serves for its key identifier, and
// records its number on the row every org has of that CA, in one
// transaction. The model names the row of the org that imports it: an
// External issuer whose SKID is the IKID of the CRL, else the issuer is not
// found. A deployment has one CRL for a key identifier, whichever org
// imports it, and it only moves forward: a CRL whose number is not greater
// than the stored one, or that was issued before it, fails with
// ErrStaleCrlNumber, as a StaleCrlError that has the number and the time of
// the last one. That holds when the CRL is gone with the last row of
// the CA: its number, its time and its digest are kept (last_crl), and only
// that CRL or a newer one is taken. The CRL of a CA whose key the deployment
// has is published, not imported: ErrIssuerKeyConflict. The service verifies
// the CRL; nothing of it is checked here.
func (p *Provider) ImportCrl(ctx context.Context, m *model.Crl) (*model.Crl, error) {
	im := *m
	if im.ID.IsZero() {
		im.ID = p.NextID()
	}
	if im.IssuerID.IsZero() {
		return nil, errors.New("invalid issuer ID")
	}
	if im.Ikid == "" {
		return nil, errors.New("invalid ikid: required")
	}
	err := query.CheckOrg(im.OrgID.UInt64())
	if err != nil {
		return nil, err
	}

	defer DbMeasureSince(time.Now())

	return withAuthorityWrite(ctx, p, func(tx *Provider) (*model.Crl, error) {
		q, _ := query.GetUpstreamIssuer()
		issuer, err := xdb.QueryRow[model.Issuer](ctx, tx, q, im.IssuerID, im.OrgID)
		if err != nil {
			return nil, query.NotFound(err, schema.IssuerTableInfo.Name, im.IssuerID)
		}
		if issuer.Skid != im.Ikid {
			return nil, errors.Errorf("crl ikid %s does not match issuer %s", im.Ikid, im.IssuerID.String())
		}
		use, err := tx.lockIssuerKey(ctx, issuer, issuer.Sha256)
		if err != nil {
			return nil, err
		}
		if use.holders > 0 {
			return nil, errors.WithStack(ErrIssuerKeyConflict)
		}
		current, err := tx.GetCrl(ctx, im.Ikid)
		switch {
		case err == nil:
			if im.CrlNumber <= current.CrlNumber || im.ThisUpdate.UTC().Before(current.ThisUpdate.UTC()) {
				return nil, errors.WithStack(&StaleCrlError{
					CrlNumber:  current.CrlNumber,
					ThisUpdate: current.ThisUpdate,
				})
			}
		case query.IsNotFound(err):
			err = tx.checkLastCrl(ctx, &im)
			if err != nil {
				return nil, err
			}
		default:
			return nil, errors.WithMessage(err, "unable to read current crl")
		}
		im.ProjectID = issuer.ProjectID
		im.Issuer = issuer.Subject

		// the service verified the CRL, the rest is of the row of the issuer
		err = xdb.Validate(&im)
		if err != nil {
			return nil, errors.WithStack(err)
		}

		q, name := query.PublishCrl()
		defer DbMeasureQuerySince(name, time.Now())

		res, err := xdb.QueryRow[model.Crl](ctx, tx, q,
			im.ID,
			im.OrgID,
			im.ProjectID,
			im.IssuerID,
			im.Ikid,
			im.CrlNumber,
			im.ThisUpdate,
			im.NextUpdate,
			im.Issuer,
			im.Pem,
			query.LocationsArg(im.Locations),
		)
		if err != nil {
			p.CheckErrIDConflict(ctx, err, im.ID.UInt64())
			return nil, errors.WithMessage(err, "unable to store crl")
		}
		_, err = tx.ExecContext(ctx, query.SetUpstreamCrlNumber(), im.CrlNumber, im.Ikid)
		if err != nil {
			return nil, errors.WithMessage(err, "unable to update the crl number of the upstream CA")
		}
		q, _ = query.SetLastCrl()
		_, err = tx.ExecContext(ctx, q, im.Ikid, im.CrlNumber, im.ThisUpdate, pemSha256(im.Pem))
		if err != nil {
			return nil, errors.WithMessage(err, "unable to record the last crl of the upstream CA")
		}
		return res, nil
	})
}

// checkLastCrl refuses, with a StaleCrlError, a CRL that is older than the
// last one imported for the upstream CA, when the deployment serves none:
// the CRL went with the last row orgs had of the CA, and what it revoked
// stays revoked. That last CRL itself is taken again: it may be the current
// one of the CA. It is known by its content, since a CA can sign two lists
// with one number and one time of issue.
func (p *Provider) checkLastCrl(ctx context.Context, m *model.Crl) error {
	last, err := p.getLastCrl(ctx, m.Ikid)
	if err != nil {
		return err
	}
	if last == nil || pemSha256(m.Pem) == last.PemSha256 {
		return nil
	}
	if m.CrlNumber <= last.CrlNumber || m.ThisUpdate.UTC().Before(last.ThisUpdate.UTC()) {
		return errors.WithStack(&StaleCrlError{
			CrlNumber:  last.CrlNumber,
			ThisUpdate: last.ThisUpdate,
		})
	}
	return nil
}

// pemSha256 returns the SHA-256 of the PEM of a CRL in hex. The service
// encodes the CRL it verified, so one CRL has one PEM whatever the file it
// came from.
func pemSha256(pem string) string {
	sum := sha256.Sum256([]byte(pem))
	return hex.EncodeToString(sum[:])
}
