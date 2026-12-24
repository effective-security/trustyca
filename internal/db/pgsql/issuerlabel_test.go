package pgsql_test

import (
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/tests/testutils"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

// Test_Issuer_Label covers the issuers that share a label in one scope, as a
// renewal leaves them: one Active, one Pending, and any number of retired ones
func Test_Issuer_Label(t *testing.T) {
	_, org := setupOwnerAndOrg(t, "Test_Issuer_Label")
	project, err := provider.RegisterProject(ctx, &model.Project{OrgID: org.ID, Name: "Label"})
	require.NoError(t, err)
	root := testutils.NewTestCA(t, "Label Root", nil)
	orgID := org.ID.UInt64()

	for name, projectID := range map[string]xdb.ID{
		"org":     xdb.ID(0),
		"project": project.ID,
	} {
		t.Run(name, func(t *testing.T) {
			newIssuer := func(label string, status pb.IssuerStatus_Enum) *model.Issuer {
				m := newTestIssuer(org.ID, projectID, label, testutils.NewTestCA(t, "Label CA", root), pb.AuthorityType_Issuing, xdb.ID(0))
				m.Status = status
				if status == pb.IssuerStatus_Pending {
					m.CsrPem = "-----BEGIN CERTIFICATE REQUEST-----\nMIIB\n-----END CERTIFICATE REQUEST-----\n"
				}
				return m
			}
			find := func() uint64 {
				t.Helper()
				m, err := provider.FindIssuer(ctx, orgID, projectID.UInt64(), "L2")
				require.NoError(t, err)
				return m.ID.UInt64()
			}
			current := func() []uint64 {
				t.Helper()
				rows, err := provider.GetLabelIssuers(ctx, orgID, projectID.UInt64(), "L2")
				require.NoError(t, err)
				ids := make([]uint64, len(rows))
				for i, m := range rows {
					ids[i] = m.ID.UInt64()
				}
				return ids
			}

			assert.Empty(t, current())

			destroyed := registerIssuer(t, newIssuer("L2", pb.IssuerStatus_Destroyed))
			assert.Equal(t, destroyed.ID.UInt64(), find())
			archived := registerIssuer(t, newIssuer("L2", pb.IssuerStatus_Archived))
			assert.Equal(t, archived.ID.UInt64(), find(), "the newest of the retired ones")
			archived2 := registerIssuer(t, newIssuer("L2", pb.IssuerStatus_Archived))
			assert.Equal(t, archived2.ID.UInt64(), find(), "the newest of the retired ones")
			assert.Empty(t, current(), "a retired issuer does not hold the label")

			active := registerIssuer(t, newIssuer("L2", pb.IssuerStatus_Active))
			assert.Equal(t, active.ID.UInt64(), find())
			assert.Equal(t, []uint64{active.ID.UInt64()}, current())

			pending := registerIssuer(t, newIssuer("L2", pb.IssuerStatus_Pending))
			assert.Equal(t, active.ID.UInt64(), find(), "the Active one comes before a newer Pending one")
			assert.Equal(t, []uint64{active.ID.UInt64(), pending.ID.UInt64()}, current())

			for _, status := range []pb.IssuerStatus_Enum{pb.IssuerStatus_Active, pb.IssuerStatus_Pending} {
				_, err := provider.RegisterIssuer(ctx, newIssuer("L2", status), nil)
				assert.True(t, db.IsUniqueViolation(err, db.UniqueIssuerLabel), "a second %s issuer: %v", status, err)
			}

			// another label, and the label in another scope, are not affected
			registerIssuer(t, newIssuer("L2-other", pb.IssuerStatus_Active))
			assert.Equal(t, []uint64{active.ID.UInt64(), pending.ID.UInt64()}, current())

			_, err := provider.ArchiveIssuer(ctx, orgID, active.ID.UInt64())
			require.NoError(t, err)
			assert.Equal(t, pending.ID.UInt64(), find(), "the Pending one comes before the retired ones")
			assert.Equal(t, []uint64{pending.ID.UInt64()}, current())

			next := registerIssuer(t, newIssuer("L2", pb.IssuerStatus_Active))
			assert.Equal(t, next.ID.UInt64(), find(), "the label of an archived issuer is free")
		})
	}

	_, err = provider.GetLabelIssuers(ctx, 0, 0, "L2")
	assert.ErrorIs(t, err, db.ErrOrgRequired)
}

// Test_Issuer_LabelIndex covers the lookup by label in every status, which a
// signature needs: the unique index of the labels has the issuers that hold
// one only, and does not serve it
func Test_Issuer_LabelIndex(t *testing.T) {
	var count int
	err := provider.QueryRowContext(ctx, `SELECT count(*) FROM pg_indexes
		WHERE schemaname = 'trustyca' AND tablename = 'issuer'
		AND indexdef LIKE '%(org_id, project_id, label%' AND indexdef NOT LIKE '% WHERE %'`).Scan(&count)
	require.NoError(t, err)
	assert.Equal(t, 1, count)
}

// Test_Issuer_Archive covers the archival of an issuer that another one
// replaces: only an Active issuer of the org is archived
func Test_Issuer_Archive(t *testing.T) {
	_, org := setupOwnerAndOrg(t, "Test_Issuer_Archive")
	root := testutils.NewTestCA(t, "Archive Root", nil)
	orgID := org.ID.UInt64()
	register := func(label string, status pb.IssuerStatus_Enum) *model.Issuer {
		t.Helper()
		m := newTestIssuer(org.ID, xdb.ID(0), label, testutils.NewTestCA(t, "Archive CA", root), pb.AuthorityType_Issuing, xdb.ID(0))
		m.Status = status
		m.CsrPem = "csr"
		return registerIssuer(t, m)
	}
	active := register("active", pb.IssuerStatus_Active)

	_, err := provider.ArchiveIssuer(ctx, orgID+1, active.ID.UInt64())
	assert.True(t, xdb.IsNotFoundError(err), "another org: %v", err)
	kept, err := provider.GetIssuer(ctx, active.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, pb.IssuerStatus_Active, kept.Status)

	res, err := provider.ArchiveIssuer(ctx, orgID, active.ID.UInt64())
	require.NoError(t, err)
	assert.Equal(t, active.ID.UInt64(), res.ID.UInt64())
	assert.Equal(t, pb.IssuerStatus_Archived, res.Status)
	assert.Equal(t, active.Pem, res.Pem)
	assert.Equal(t, active.KeyID, res.KeyID)

	_, err = provider.ArchiveIssuer(ctx, orgID, active.ID.UInt64())
	assert.EqualError(t, err, "record not found: issuer: "+active.ID.String(), "it is archived once")
	for _, status := range []pb.IssuerStatus_Enum{pb.IssuerStatus_Pending, pb.IssuerStatus_Destroyed} {
		m := register(status.String(), status)
		_, err = provider.ArchiveIssuer(ctx, orgID, m.ID.UInt64())
		assert.True(t, xdb.IsNotFoundError(err), "%s: %v", status, err)
	}
}
