package ca_test

import (
	"crypto/x509"
	"math/big"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

func TestRevokedIssuers(t *testing.T) {
	t.Parallel()

	orgID := xdb.NewID(31)
	root := testutils.NewTestCA(t, "Revoking Root", nil)
	l1 := testutils.NewTestCA(t, "Revoking L1", root)
	// a CA of the same name with another key
	namesake := testutils.NewTestCA(t, "Revoking L1", root)
	revoked := testutils.NewTestCA(t, "Revoked Issuing", l1)
	good := testutils.NewTestCA(t, "Good Issuing", l1)
	foreign := testutils.NewTestCA(t, "Foreign Issuing", namesake)

	row := func(c *testutils.TestCA, label string) *model.SignedIssuer {
		return &model.SignedIssuer{
			ID:           xdb.NewID(7101),
			OrgID:        orgID,
			Label:        label,
			Status:       pb.IssuerStatus_Active,
			SerialNumber: c.Cert.SerialNumber.String(),
			Pem:          testutils.CertPEM(c.Cert),
		}
	}
	upstream := issuerRowOf(orgID, xdb.ID(0), l1, pb.IssuerStatus_External)
	now := time.Now().UTC().Truncate(time.Second)
	revokedAt := now.Add(-2 * time.Hour)
	entry := func(c *testutils.TestCA, reason int) x509.RevocationListEntry {
		return x509.RevocationListEntry{
			SerialNumber:   c.Cert.SerialNumber,
			RevocationTime: revokedAt,
			ReasonCode:     reason,
		}
	}
	crl := signCrl(t, l1, &x509.RevocationList{
		Number:     big.NewInt(5),
		ThisUpdate: now.Add(-time.Hour),
		NextUpdate: now.Add(time.Hour),
		RevokedCertificateEntries: []x509.RevocationListEntry{
			{SerialNumber: big.NewInt(1001), RevocationTime: revokedAt},
			entry(revoked, 1),
			entry(foreign, 4),
		},
	})
	revocations, err := ca.NewRevocations(upstream, crl)
	require.NoError(t, err)
	assert.ElementsMatch(t, []string{
		"1001",
		revoked.Cert.SerialNumber.String(),
		foreign.Cert.SerialNumber.String(),
	}, revocations.Serials())

	list, err := revocations.Issuers([]*model.SignedIssuer{
		row(good, "good"),
		// its certificate names the CA, which did not sign it
		row(foreign, "foreign"),
		row(revoked, "revoked"),
	})
	require.NoError(t, err)
	require.Len(t, list, 1)
	assert.Equal(t, "revoked", list[0].Issuer.Label)
	assert.Equal(t, revokedAt, list[0].RevokedAt)
	assert.Equal(t, pb.ReasonCode_KeyCompromise, list[0].Reason)

	// a row that does not parse is an error, and hides no other
	broken := row(revoked, "broken")
	broken.Pem = "not a certificate"
	list, err = revocations.Issuers([]*model.SignedIssuer{broken, row(revoked, "revoked")})
	assert.ErrorContains(t, err, "invalid certificate of issuer 7101")
	require.Len(t, list, 1)
	assert.Equal(t, "revoked", list[0].Issuer.Label)

	// the error names each of them
	second := row(revoked, "second")
	second.ID = xdb.NewID(7102)
	second.Pem = "not a certificate"
	list, err = revocations.Issuers([]*model.SignedIssuer{broken, second})
	assert.Empty(t, list)
	assert.ErrorContains(t, err, "invalid certificate of issuer 7101")
	assert.ErrorContains(t, err, "invalid certificate of issuer 7102")

	upstream.Pem = "not a certificate"
	_, err = ca.NewRevocations(upstream, crl)
	assert.ErrorContains(t, err, "invalid certificate of issuer 7001")
}
