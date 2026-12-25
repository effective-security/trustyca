package model

import (
	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/xdb"
)

// ResponderIssuer is an issuer as its delegated OCSP responder is checked: its
// label and its settings. The row is a projection of the issuer table without
// the certificates and the key columns.
type ResponderIssuer struct {
	ID     xdb.ID
	Label  string
	Config JSON
}

// ScanRow scans the projection
func (m *ResponderIssuer) ScanRow(rows xdb.Row) error {
	err := rows.Scan(
		&m.ID,
		&m.Label,
		&m.Config,
	)
	if err != nil {
		return errors.WithStack(err)
	}
	return nil
}

// GetConfig returns the runtime settings, as Issuer.GetConfig does
func (m *ResponderIssuer) GetConfig() (*pb.IssuerConfig, error) {
	return issuerConfig(m.ID, m.Config)
}

// ResponderIssuerResult is a page of the issuers of a responder profile
type ResponderIssuerResult struct {
	Rows        []*ResponderIssuer
	HasNextPage bool
	Cursor      string
}

// SetResultWithCursor sets the page and the cursor of the next page from its
// last row
func (p *ResponderIssuerResult) SetResultWithCursor(rows []*ResponderIssuer, hasNextPage bool, cursor func(lastRow *ResponderIssuer) string) {
	p.Rows = rows
	p.HasNextPage = hasNextPage
	if hasNextPage && len(rows) > 0 {
		p.Cursor = cursor(rows[len(rows)-1])
	}
}
