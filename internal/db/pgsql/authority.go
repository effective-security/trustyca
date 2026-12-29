package pgsql

import (
	"context"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
)

// AuthorityTx provides the transactional part of an authority operation.
// It is valid only during the callback passed to WithAuthorityTx.
type AuthorityTx interface {
	// GetPolicy reads the applicable approval policy.
	GetPolicy(ctx context.Context, orgID, projectID uint64) (*model.CaPolicy, error)
	// LockIssuerKeys takes the locks of the keys of an issuer and of the
	// CAs above it together, before either is registered.
	LockIssuerKeys(ctx context.Context, rows []*model.Issuer) error
	// RegisterIssuer stores the issuer and any root anchor.
	RegisterIssuer(ctx context.Context, m *model.Issuer, anchor *model.RootCertificate) (*model.Issuer, error)
	// UpdateIssuer changes issuer status or settings.
	UpdateIssuer(ctx context.Context, req *query.UpdateIssuerRequest) (*model.Issuer, error)
	// ArchiveIssuer archives an Active issuer that another one replaces.
	ArchiveIssuer(ctx context.Context, orgID, id uint64) (*model.Issuer, error)
	// ActivateIssuer installs the certificate on a pending issuer.
	ActivateIssuer(ctx context.Context, m *model.Issuer) (*model.Issuer, error)
	// RegisterUpstreamIssuers stores the CAs above an issuer whose keys
	// are not in the deployment and returns the rows it inserted.
	RegisterUpstreamIssuers(ctx context.Context, rows []*model.Issuer) ([]*model.Issuer, error)
	// GetCrls returns the current CRLs of the issuers with the key
	// identifiers. After RegisterUpstreamIssuers no import changes the CRL
	// of the CAs of its rows until the transaction ends.
	GetCrls(ctx context.Context, ikids []string) ([]*model.Crl, error)
	// RegisterCertificate records the certificate and its issue event.
	RegisterCertificate(ctx context.Context, m *model.Certificate, evt *model.Event) (*model.Certificate, error)
	// FindProfile returns the profile of the exact scope and label. No
	// profile of the org changes until the transaction ends.
	FindProfile(ctx context.Context, orgID, projectID uint64, label string) (*model.CertificateProfile, error)
	// ListResponderIssuers lists the issuers that have a profile as their
	// delegated OCSP responder. In an exclusive transaction no operation
	// changes them until it ends.
	ListResponderIssuers(ctx context.Context, req *query.ListResponderIssuersRequest) (*model.ResponderIssuerResult, error)
	// RegisterProfile creates or replaces a profile; the transaction is
	// exclusive.
	RegisterProfile(ctx context.Context, m *model.CertificateProfile) (*model.CertificateProfile, error)
	// DeleteProfile deletes a profile; the transaction is exclusive.
	DeleteProfile(ctx context.Context, orgID, id uint64) (int64, error)
	// SetPolicy replaces the policy for one scope.
	SetPolicy(ctx context.Context, m *model.CaPolicy) (*model.CaPolicy, error)
	// GetKeyProvider returns a key provider of the org. It does not change
	// until the transaction ends, so an issuer is stored under the version
	// that has its key.
	GetKeyProvider(ctx context.Context, orgID, id uint64) (*model.KeyProvider, error)
	// CompleteCeremony records the result under the current lease.
	CompleteCeremony(ctx context.Context, req *query.CompleteCeremonyRequest) (*model.Ceremony, error)
}

// WithAuthorityTx serializes the changes of what an operation checks, the
// approval policies and the profiles of the org, against its last read and all
// its writes: the operations share the lock of the org, and such a change is
// exclusive. The org exists even before its first policy and covers both
// inherited and project-specific rows.
func (p *Provider) WithAuthorityTx(ctx context.Context, orgID uint64, exclusive bool, run func(AuthorityTx) error) error {
	if err := query.CheckOrg(orgID); err != nil {
		return err
	}
	_, err := withAuthorityWrite(ctx, p, func(tx *Provider) (struct{}, error) {
		var id uint64
		err := tx.QueryRowContext(ctx, query.LockAuthorityPolicy(exclusive), orgID).Scan(&id)
		if err != nil {
			return struct{}{}, errors.WithMessage(err, "unable to lock org")
		}
		return struct{}{}, run(tx)
	})
	return err
}

// An issuer and its anchor, or a certificate and its event, can also be
// registered independently. Join the caller's transaction when present.
func withAuthorityWrite[T any](ctx context.Context, p *Provider, write func(*Provider) (T, error)) (T, error) {
	if p.tx != nil {
		return write(p)
	}
	var zero T
	tx, err := p.BeginTx(ctx, nil)
	if err != nil {
		return zero, errors.WithStack(err)
	}
	// Close rolls back an uncommitted transaction and logs close errors.
	defer tx.Close()
	res, err := write(tx.(*Provider))
	if err != nil {
		return zero, err
	}
	if err = tx.Commit(); err != nil {
		return zero, errors.WithStack(err)
	}
	return res, nil
}
