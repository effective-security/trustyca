package backend_test

import (
	"context"
	"testing"
	"time"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/xdb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/grpc/codes"
)

// waitingForOrg counts the statements that wait for the lock of an org behind
// the transaction of a backend process. An event that is stored meanwhile waits
// for the org too: it is not counted, and the call may wait behind it.
const waitingForOrg = `WITH RECURSIVE blocked(pid) AS (
	SELECT $1::int
	UNION
	SELECT a.pid FROM pg_stat_activity a JOIN blocked b ON b.pid = ANY(pg_blocking_pids(a.pid))
)
SELECT COUNT(*) FROM pg_stat_activity JOIN blocked USING (pid) WHERE query LIKE '%FROM trustyca.org%FOR %'`

// whileLocked runs the call while another transaction holds the lock of the
// org, makes its change once the call waits for it, and returns the error of
// the call
func (e *orgProvidersEnv) whileLocked(t *testing.T, o *ownerOrg, call func() error, change func(tx db.Provider) error) error {
	t.Helper()
	ctx := context.Background()
	done := make(chan error, 1)
	err := e.provider.WithAuthorityTx(ctx, o.id.UInt64(), true, func(tx db.AuthorityTx) error {
		p := tx.(db.Provider)
		var pid int
		err := p.QueryRowContext(ctx, "SELECT pg_backend_pid()").Scan(&pid)
		if err != nil {
			return err
		}
		go func() { done <- call() }()
		require.Eventually(t, func() bool {
			var waiting int
			err := e.provider.QueryRowContext(ctx, waitingForOrg, pid).Scan(&waiting)
			return err == nil && waiting > 0
		}, 10*time.Second, 5*time.Millisecond, "the call waits")
		return change(p)
	})
	require.NoError(t, err)
	return <-done
}

// TestService_Responder_Concurrent covers the changes that take the delegated
// OCSP responder of an issuer together and not alone, over the configured
// database: the second one sees the first
func TestService_Responder_Concurrent(t *testing.T) {
	e := newOrgProvidersEnv(t)
	svc := e.instance(t, false)
	o := e.org(t, svc, "Responders")
	id := o.id.UInt64()
	project, err := e.provider.RegisterProject(o.ctx, &model.Project{OrgID: o.id, Name: "Responders"})
	require.NoError(t, err)
	projectID := project.ID.String()
	settings := &pb.IssuerConfig{
		AllowedProfiles:      []string{e2eOCSPProfile},
		DelegatedOcspProfile: e2eOCSPProfile,
	}
	register := func(projectID string) *pb.CertProfile {
		t.Helper()
		res, err := svc.RegisterProfile(o.ctx, &privpb.RegisterProfileRequest{
			ProjectID: projectID,
			Profile: &pb.CertProfile{
				Label:       e2eOCSPProfile,
				IssuerLabel: model.AnyIssuerLabel,
				Expiry:      "168h",
				Backdate:    "30m",
				Usages:      []string{"digital signature", "ocsp signing"},
				OcspNoCheck: true,
			},
		})
		require.NoError(t, err)
		return res
	}
	// remove deletes a profile in the transaction that holds the lock
	remove := func(p *pb.CertProfile) func(tx db.Provider) error {
		return func(tx db.Provider) error {
			n, err := tx.DeleteProfile(context.Background(), id, mustID(t, p.ID))
			assert.EqualValues(t, 1, n)
			return err
		}
	}
	deletion := func(p *pb.CertProfile) func() error {
		return func() error {
			_, err := svc.DeleteProfile(o.ctx, &privpb.DeleteProfileRequest{ID: p.ID})
			return err
		}
	}

	// the settings name the profile that is deleted
	ofOrg := register("")
	issuer, err := svc.RegisterIssuer(o.ctx, rootRequest("SETTINGS", ""))
	require.NoError(t, err)
	err = e.whileLocked(t, o, func() error {
		_, err := svc.UpdateIssuer(o.ctx, &privpb.UpdateIssuerRequest{ID: issuer.ID, Config: settings})
		return err
	}, remove(ofOrg))
	requireStatus(t, err, codes.FailedPrecondition,
		`invalid config of issuer SETTINGS: delegated OCSP profile "`+e2eOCSPProfile+`" is not found`)
	row, err := e.provider.GetIssuer(o.ctx, mustID(t, issuer.ID))
	require.NoError(t, err)
	assert.True(t, row.Config.IsEmpty(), "the change is rolled back: %s", row.Config)

	// the profile of a project and the one of the org, which takes its place
	ofOrg, ofProject := register(""), register(projectID)
	req := rootRequest("FALLBACK", "")
	req.ProjectID = projectID
	req.Config = settings
	issuer, err = svc.RegisterIssuer(o.ctx, req)
	require.NoError(t, err)
	refused := `profile "` + e2eOCSPProfile + `" is the delegated OCSP responder of issuer FALLBACK (` + issuer.ID +
		`), which would sign nothing: delegated OCSP profile "` + e2eOCSPProfile + `" is not found`

	requireStatus(t, e.whileLocked(t, o, deletion(ofOrg), remove(ofProject)), codes.FailedPrecondition, refused)
	found, err := e.provider.FindProfile(o.ctx, id, 0, e2eOCSPProfile)
	require.NoError(t, err)
	assert.Equal(t, ofOrg.ID, found.ID.String())

	ofProject = register(projectID)
	requireStatus(t, e.whileLocked(t, o, deletion(ofProject), remove(ofOrg)), codes.FailedPrecondition, refused)
	found, err = e.provider.FindProfile(o.ctx, id, project.ID.UInt64(), e2eOCSPProfile)
	require.NoError(t, err)
	assert.Equal(t, ofProject.ID, found.ID.String())
	assert.Equal(t, xdb.IDString(id), found.OrgID.String())
}
