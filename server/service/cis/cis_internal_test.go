package cis

import (
	"database/sql"
	stderrors "errors"
	"testing"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/internal/db/pgsql/query"
	"github.com/effective-security/trustyca/mocks/mocktrustycadb"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"go.uber.org/mock/gomock"
)

// TestCertificateBySKID_NotFound checks the error of the lookup by SKID for a
// key that has no certificate: the list has no row, and the error names the
// table and the key, as the one of a read of one row of the provider does. The
// service answers "certificate not found" without that error, so its callers
// do not see what it says.
func TestCertificateBySKID_NotFound(t *testing.T) {
	t.Parallel()

	const (
		skid  = "nope"
		table = "certificate"
	)
	caDb := mocktrustycadb.NewMockCaReadonlyDb(gomock.NewController(t))
	caDb.EXPECT().ListCertificates(gomock.Any(), &query.ListCertificatesRequest{
		AllOrgs: true,
		SKID:    skid,
		Limit:   1,
	}).Return(&model.CertificateResult{}, nil)
	svc, err := New(caDb)
	require.NoError(t, err)

	_, err = svc.certificateBySKID(t.Context(), skid)
	require.EqualError(t, err, "record not found: certificate: nope")
	var notFound *xdb.ErrorNotFound
	require.True(t, errors.As(err, &notFound))
	assert.Equal(t, table, notFound.Table)
	assert.Equal(t, skid, notFound.ID)
	assert.True(t, db.IsNotFound(err))
	assert.True(t, stderrors.Is(err, sql.ErrNoRows))
}
