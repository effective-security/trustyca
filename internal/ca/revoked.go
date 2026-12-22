package ca

import (
	"bytes"
	"context"
	"crypto/x509"
	"encoding/hex"
	"encoding/pem"
	"maps"
	"math/big"
	"slices"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/internal/events"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
)

const (
	// reportPageSize is the number of issuers read per query when the ones
	// a CRL revokes are reported
	reportPageSize = 100
	// reportPageTimeout bounds the report of a page of issuers, which does
	// not end with the request that imported the CRL
	reportPageTimeout = 10 * time.Second
)

// RevocableStatuses are the lifecycle statuses of the issuers whose
// revocation by the CA above them is for their org to act on: the Active
// ones, which still sign, and the External ones, which are upstream CAs
// themselves. An Archived or Destroyed issuer is out of use already.
var RevocableStatuses = []pb.IssuerStatus_Enum{
	pb.IssuerStatus_Active,
	pb.IssuerStatus_External,
}

// RevokedIssuer is an issuer of the deployment whose certificate the CRL of
// the CA above it lists
type RevokedIssuer struct {
	// Issuer is the row of the issuer
	Issuer *model.SignedIssuer
	// RevokedAt is the time of the revocation, as the CRL has it
	RevokedAt time.Time
	// Reason is the reason of the revocation, as the CRL has it
	Reason pb.ReasonCode_Enum
}

// Revocations are the entries of a verified CRL of an upstream CA, to find
// the issuers of the deployment that it revokes:
//
//	revocations, err := NewRevocations(upstream, crl)
//	// list the rows by revocations.Serials(), a page at a time
//	revoked, err := revocations.Issuers(page.Rows)
type Revocations struct {
	ca      *x509.Certificate
	entries map[string]*x509.RevocationListEntry
}

// NewRevocations returns the entries of the CRL, which UpstreamCrl verified
// for the upstream CA
func NewRevocations(upstream *model.Issuer, crl *x509.RevocationList) (*Revocations, error) {
	ca, err := issuerCertificate(upstream.ID, upstream.Pem)
	if err != nil {
		return nil, err
	}
	entries := make(map[string]*x509.RevocationListEntry, len(crl.RevokedCertificateEntries))
	for i := range crl.RevokedCertificateEntries {
		entry := &crl.RevokedCertificateEntries[i]
		entries[entry.SerialNumber.String()] = entry
	}
	return &Revocations{
		ca:      ca,
		entries: entries,
	}, nil
}

// Serials returns the serial numbers of the entries, as the rows of issuers
// have them, in a stable order
func (r *Revocations) Serials() []string {
	return slices.Sorted(maps.Keys(r.entries))
}

// Issuers returns the issuers among the rows that the CRL revokes. A row
// counts when the upstream CA signed its certificate, not when it only names
// it. A row that does not parse is left out and is in the error, which comes
// with the issuers that were found.
func (r *Revocations) Issuers(rows []*model.SignedIssuer) ([]*RevokedIssuer, error) {
	var res []*RevokedIssuer
	var failed error
	for _, row := range rows {
		crt, err := issuerCertificate(row.ID, row.Pem)
		if err != nil {
			failed = errors.Join(failed, err)
			continue
		}
		entry, ok := r.entries[crt.SerialNumber.String()]
		if !ok || crt.CheckSignatureFrom(r.ca) != nil {
			continue
		}
		res = append(res, &RevokedIssuer{
			Issuer:    row,
			RevokedAt: entry.RevocationTime.UTC(),
			Reason:    pb.ReasonCode_Enum(entry.ReasonCode),
		})
	}
	return res, failed
}

// issuerCertificate parses the certificate of an issuer row
func issuerCertificate(id xdb.ID, certPEM string) (*x509.Certificate, error) {
	crt, err := certutil.ParseFromPEM([]byte(certPEM))
	if err != nil {
		return nil, errors.WithMessagef(err, "invalid certificate of issuer %s", id.String())
	}
	return crt, nil
}

// parseStoredCrl parses the PEM of a CRL the deployment serves
func parseStoredCrl(m *model.Crl) (*x509.RevocationList, error) {
	block, _ := pem.Decode([]byte(m.Pem))
	if block == nil || block.Type != CrlPEMType {
		return nil, errors.Errorf("invalid CRL %d of %s: not a PEM %q block", m.CrlNumber, m.Ikid, CrlPEMType)
	}
	crl, err := x509.ParseRevocationList(block.Bytes)
	if err != nil {
		return nil, errors.WithMessagef(err, "invalid CRL %d of %s", m.CrlNumber, m.Ikid)
	}
	return crl, nil
}

// ChainRevocation is a certificate of the chain of an issuer that the CRL of
// the CA above it lists
type ChainRevocation struct {
	// Subject is the subject of the revoked certificate
	Subject string
	// IsIssuer says that it is the certificate of the issuer, not the one of
	// a CA above it
	IsIssuer bool
	// Issuer is the subject of the CA that revoked it
	Issuer string
	// CrlNumber is the number of the CRL
	CrlNumber int64
	// RevokedAt is the time of the revocation, as the CRL has it
	RevokedAt time.Time
	// Reason is the reason of the revocation, as the CRL has it
	Reason pb.ReasonCode_Enum
}

// FindChainRevocation looks the certificate of an issuer row and the ones of
// the CAs above it up in the CRLs the deployment serves, and returns the
// first one that is revoked, from the issuer up, or nil. A CRL counts when
// the CA of the chain signed it under its name, and also past its next update: what it
// revokes stays revoked until a newer CRL says otherwise. A CA without a CRL
// here revokes nothing the deployment knows of. A stored CRL that does not
// parse is an error, never a certificate in good standing.
func FindChainRevocation(ctx context.Context, reader CrlReader, row *model.Issuer) (*ChainRevocation, error) {
	crt, chain, err := issuerChain(row)
	if err != nil {
		return nil, err
	}
	ikids := make([]string, len(chain))
	for i, ca := range chain {
		ikids[i] = hex.EncodeToString(ca.SubjectKeyId)
	}
	crls, err := crlsByKeyID(ctx, reader, ikids)
	if err != nil {
		return nil, err
	}
	signed := crt
	for i, ca := range chain {
		stored := crls[ikids[i]]
		if stored != nil {
			crl, err := parseStoredCrl(stored)
			if err != nil {
				return nil, err
			}
			entry := revocationEntry(crl, signed.SerialNumber)
			// a key can have certificates with other names, and a CRL is about
			// the certificates that name its issuer
			if entry != nil && bytes.Equal(crl.RawIssuer, ca.RawSubject) && crl.CheckSignatureFrom(ca) == nil {
				return &ChainRevocation{
					Subject:   signed.Subject.String(),
					IsIssuer:  i == 0,
					Issuer:    ca.Subject.String(),
					CrlNumber: stored.CrlNumber,
					RevokedAt: entry.RevocationTime.UTC(),
					Reason:    pb.ReasonCode_Enum(entry.ReasonCode),
				}, nil
			}
		}
		signed = ca
	}
	return nil, nil
}

// revocationEntry returns the entry of a serial number, or nil
func revocationEntry(crl *x509.RevocationList, serial *big.Int) *x509.RevocationListEntry {
	for i := range crl.RevokedCertificateEntries {
		entry := &crl.RevokedCertificateEntries[i]
		if entry.SerialNumber.Cmp(serial) == 0 {
			return entry
		}
	}
	return nil
}

// RevocationReporter tells the orgs whose issuers the CRL of an upstream CA
// revokes, with a CertificateRevoked event each and a warning in the log.
// Such an issuer keeps its status: whether to archive it is up to its org.
// ImportCrl of the backend service reports the CRL it stored, and the
// crl_renewal task the stored CRLs (ReportAll), which finds what an import
// that was cut off left out. An issuer is reported once for a CRL that lists
// it while it is in use: the DB records the number of the CRL with the event
// (db.ReportRevokedIssuer), so the two, and several instances, can run at
// once. Only the current CRL of a CA counts: one that a newer CRL replaced
// before its report was complete is not reported, and what is still revoked
// is in the newer one.
//
// The issuers are the ones whose own certificate is listed. An org under a
// revoked CA hears of it by its row of that CA, which it lacks when the key
// of the CA is in the deployment or its key identifier is not derived from
// the key (UpstreamIssuers).
//
// A RevocationReporter is safe for concurrent use.
type RevocationReporter struct {
	db     db.CaDb
	source string
}

// NewRevocationReporter returns a reporter over the CA tables; source names
// the component in the events
func NewRevocationReporter(caDb db.CaDb, source string) *RevocationReporter {
	return &RevocationReporter{
		db:     caDb,
		source: source,
	}
}

// ReportResult counts the outcome of a report
type ReportResult struct {
	// Reported is the number of issuers whose org was told
	Reported int
	// Failed is the number of failures: a CRL or a page of issuers that was
	// not read, the rows of a page that do not parse, or an event that was
	// not written; every failure is logged
	Failed int
}

// Report reports the issuers that the CRL of an upstream CA, which
// UpstreamCrl verified, revokes and that were not reported for it. The end
// of the context does not stop it: each page has its own time limit. A
// failure is logged and counted, and the next run of ReportAll covers it; a
// report without one is complete, and ReportAll does not read the CRL again.
func (r *RevocationReporter) Report(ctx context.Context, upstream *model.Issuer, stored *model.Crl, crl *x509.RevocationList) *ReportResult {
	res := &ReportResult{}
	ref := query.StoredCrl{
		ID:        stored.ID.UInt64(),
		Ikid:      stored.Ikid,
		CrlNumber: stored.CrlNumber,
	}
	if len(crl.RevokedCertificateEntries) > 0 {
		r.reportEntries(ctx, upstream, ref, crl, res)
	}
	if res.Failed > 0 {
		return res
	}
	doneCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), reportPageTimeout)
	defer cancel()
	err := r.db.SetCrlReported(doneCtx, ref)
	if err != nil {
		r.failed(ctx, ref.Ikid, ref.CrlNumber, errors.WithMessage(err, "unable to record that the CRL is reported"), res)
	}
	return res
}

// reportEntries reports the issuers that the entries of a CRL revoke, a page
// at a time
func (r *RevocationReporter) reportEntries(ctx context.Context, upstream *model.Issuer, ref query.StoredCrl, crl *x509.RevocationList, res *ReportResult) {
	revocations, err := NewRevocations(upstream, crl)
	if err != nil {
		r.failed(ctx, ref.Ikid, ref.CrlNumber, err, res)
		return
	}
	req := &query.ListSignedIssuersRequest{
		Issuer:        upstream.Subject,
		SerialNumbers: revocations.Serials(),
		Statuses:      RevocableStatuses,
		CrlNumber:     ref.CrlNumber,
		Limit:         reportPageSize,
	}
	for more := true; more; {
		more, err = r.reportPage(ctx, upstream, ref, revocations, req, res)
		if err != nil {
			r.failed(ctx, ref.Ikid, ref.CrlNumber, err, res)
		}
	}
}

// failed logs and counts a failure that is not the one of an event
func (r *RevocationReporter) failed(ctx context.Context, ikid string, crlNumber int64, err error, res *ReportResult) {
	res.Failed++
	logger.ContextKV(ctx, xlog.ERROR,
		"reason", "revoked_issuers",
		"ikid", ikid,
		"crl_number", crlNumber,
		"err", err.Error())
}

// reportPage reports the revoked issuers of a page and moves the request to
// the next one, if there is one. Every org under an upstream CA has a row of
// it, so the time limit is that of a page and the events are written one by
// one. The error is that of the list or of the rows that do not parse; an
// event that is not written is logged with its org.
func (r *RevocationReporter) reportPage(ctx context.Context, upstream *model.Issuer, ref query.StoredCrl, revocations *Revocations, req *query.ListSignedIssuersRequest, res *ReportResult) (bool, error) {
	pageCtx, cancel := context.WithTimeout(context.WithoutCancel(ctx), reportPageTimeout)
	defer cancel()

	page, err := r.db.ListSignedIssuers(pageCtx, req)
	if err != nil {
		return false, errors.WithMessage(err, "unable to list issuers")
	}
	revoked, failed := revocations.Issuers(page.Rows)
	for _, issuer := range revoked {
		r.reportIssuer(pageCtx, upstream, ref, issuer, res)
	}
	if !page.HasNextPage {
		return false, failed
	}
	req.Cursor, err = query.ParseCursor(page.Cursor)
	if err != nil {
		return false, errors.Join(failed, err)
	}
	return true, failed
}

// reportIssuer tells the org of one issuer
func (r *RevocationReporter) reportIssuer(ctx context.Context, upstream *model.Issuer, ref query.StoredCrl, revoked *RevokedIssuer, res *ReportResult) {
	issuer := revoked.Issuer
	// no caller identity: the actor can be of another org. No reference:
	// the one of this event type is a certificate record, and an issuer
	// has none
	evt := events.New(context.Background(), r.source, pb.EventType_CertificateRevoked, "Issuer revoked by the CA above it").
		Org(issuer.OrgID).
		Project(issuer.ProjectID).
		Description("issuer %q is still %s, and CRL %d of %q revokes its certificate since %s: %s",
			issuer.Label, issuer.Status.String(), ref.CrlNumber, upstream.Subject,
			revoked.RevokedAt.Format(time.RFC3339), revoked.Reason.String()).
		Model()
	reported, err := r.db.ReportRevokedIssuer(ctx, &query.ReportRevokedIssuerRequest{
		IssuerID: issuer.ID.UInt64(),
		Crl:      ref,
		Statuses: RevocableStatuses,
	}, evt)
	if err != nil {
		// the org was not told: the log names it
		res.Failed++
		logger.ContextKV(ctx, xlog.ERROR,
			"reason", "revoked_issuer_event",
			"org_id", issuer.OrgID.UnderscoreString(),
			"issuer_id", issuer.ID.UnderscoreString(),
			"crl_number", ref.CrlNumber,
			"err", err.Error())
		return
	}
	if !reported {
		// another run reported it, it is out of use since the list, or a
		// newer CRL is stored, which has a report of its own
		return
	}
	res.Reported++
	logger.ContextKV(ctx, xlog.WARNING,
		"status", "issuer_revoked",
		"org_id", issuer.OrgID.UnderscoreString(),
		"issuer_id", issuer.ID.UnderscoreString(),
		"issuer", issuer.Label,
		"serial", issuer.SerialNumber,
		"ikid", upstream.Skid,
		"crl_number", ref.CrlNumber,
		"revocation_reason", revoked.Reason.String())
}

// ReportAll reports the issuers that the stored CRLs of the upstream CAs of
// every org revoke, for the CRLs whose report is not complete: a run that has
// nothing to repeat reads no CRL. The CRLs are read one at a time, since one
// can have MaxCrlSize. A CRL that fails is logged and counted, does not stop
// the run, and is read again by the next one. The error is a failure to list
// the CRLs or the end of the context; what was reported before it is in the
// result.
func (r *RevocationReporter) ReportAll(ctx context.Context) (*ReportResult, error) {
	res := &ReportResult{}
	req := &query.ListUnreportedCrlsRequest{
		Limit: reportPageSize,
	}
	for {
		page, err := r.db.ListUnreportedCrls(ctx, req)
		if err != nil {
			return res, errors.WithMessage(err, "unable to list the CRLs to report")
		}
		for _, row := range page.Rows {
			err = ctx.Err()
			if err != nil {
				return res, errors.WithMessage(err, "the report of the revoked issuers was stopped")
			}
			r.reportStored(ctx, row.Ikid, res)
		}
		if !page.HasNextPage {
			return res, nil
		}
		req.Cursor, err = query.ParseCursor(page.Cursor)
		if err != nil {
			return res, errors.WithMessage(err, "unable to list the CRLs to report")
		}
	}
}

// reportStored reports the issuers that the stored CRL of an upstream CA
// revokes
func (r *RevocationReporter) reportStored(ctx context.Context, ikid string, res *ReportResult) {
	stored, err := r.db.GetCrl(ctx, ikid)
	if err != nil {
		if !xdb.IsNotFoundError(err) {
			r.failed(ctx, ikid, 0, err, res)
		}
		// else the last org left the CA since the list
		return
	}
	crl, err := parseStoredCrl(stored)
	if err != nil {
		r.failed(ctx, ikid, stored.CrlNumber, err, res)
		return
	}
	upstream, err := r.db.GetIssuerBySKID(ctx, ikid)
	if err != nil {
		if !xdb.IsNotFoundError(err) {
			r.failed(ctx, ikid, stored.CrlNumber, err, res)
		}
		return
	}
	one := r.Report(ctx, upstream, stored, crl)
	res.Reported += one.Reported
	res.Failed += one.Failed
}
