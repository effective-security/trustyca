package model

import (
	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/xdb"
)

// SignedIssuer is an issuer as the CA above it knows it: its certificate,
// and where the row is. The row is a projection of the issuer table without
// the chain, the settings and the key columns, for a list that spans orgs.
type SignedIssuer struct {
	ID           xdb.ID
	OrgID        xdb.ID
	ProjectID    xdb.ID
	Label        string
	Status       pb.IssuerStatus_Enum
	SerialNumber string
	Pem          string
}

// ScanRow scans the projection
func (m *SignedIssuer) ScanRow(rows xdb.Row) error {
	err := rows.Scan(
		&m.ID,
		&m.OrgID,
		&m.ProjectID,
		&m.Label,
		&m.Status,
		&m.SerialNumber,
		&m.Pem,
	)
	if err != nil {
		return errors.WithStack(err)
	}
	return nil
}

// SignedIssuerResult is a page of signed issuers
type SignedIssuerResult struct {
	Rows        []*SignedIssuer
	HasNextPage bool
	Cursor      string
}

// SetResultWithCursor sets the page and the cursor of the next page from its
// last row
func (p *SignedIssuerResult) SetResultWithCursor(rows []*SignedIssuer, hasNextPage bool, cursor func(lastRow *SignedIssuer) string) {
	p.Rows = rows
	p.HasNextPage = hasNextPage
	if hasNextPage && len(rows) > 0 {
		p.Cursor = cursor(rows[len(rows)-1])
	}
}
