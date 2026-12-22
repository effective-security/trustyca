package model

import (
	"github.com/cockroachdb/errors"
	"github.com/effective-security/xdb"
)

// UnreportedCrl names the stored CRL of an upstream CA whose report is not
// complete. The row is a projection of the crl table without the CRL, which
// can be large.
type UnreportedCrl struct {
	ID   xdb.ID
	Ikid string
}

// ScanRow scans the projection
func (m *UnreportedCrl) ScanRow(rows xdb.Row) error {
	err := rows.Scan(
		&m.ID,
		&m.Ikid,
	)
	if err != nil {
		return errors.WithStack(err)
	}
	return nil
}

// UnreportedCrlResult is a page of CRLs
type UnreportedCrlResult struct {
	Rows        []*UnreportedCrl
	HasNextPage bool
	Cursor      string
}

// SetResultWithCursor sets the page and the cursor of the next page from its
// last row
func (p *UnreportedCrlResult) SetResultWithCursor(rows []*UnreportedCrl, hasNextPage bool, cursor func(lastRow *UnreportedCrl) string) {
	p.Rows = rows
	p.HasNextPage = hasNextPage
	if hasNextPage && len(rows) > 0 {
		p.Cursor = cursor(rows[len(rows)-1])
	}
}
