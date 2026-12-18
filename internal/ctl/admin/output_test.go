package admin_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/cliflags"
	"github.com/effective-security/trustyca/internal/ctl/admin"
	"github.com/effective-security/trustyca/privpb"
	"github.com/effective-security/trustyca/privpb/mockpb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

type outputApp struct {
	admin.App
	client  mockpb.MockAdminServer
	printed any
}

func (a *outputApp) Context() context.Context                 { return context.Background() }
func (a *outputApp) AdminClient() (privpb.AdminServer, error) { return &a.client, nil }
func (a *outputApp) Print(v any) error                        { a.printed = v; return nil }

func TestIssuerOutputReservations(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	request := filepath.Join(dir, "request.pem")
	require.NoError(t, os.WriteFile(request, []byte("request"), 0600))
	cmd := admin.IssuerSignCmd{
		Request: request,
		SignedFiles: cliflags.SignedFiles{
			Certificate:   filepath.Join(dir, "cert.pem"),
			Intermediates: filepath.Join(dir, "chain.pem"),
			Root:          dir + "/./cert.pem",
		},
	}
	app := new(outputApp)
	signed := &pb.IssuerCertificateResponse{
		Certificate: &pb.Certificate{ID: "42", Pem: "leaf"},
		Root:        "root",
	}
	app.client.SetResponse(signed)
	require.ErrorContains(t, cmd.Run(app), "file exists and is not replaced")
	assert.Zero(t, app.client.Index)
	assert.NoFileExists(t, cmd.Certificate)
	assert.NoFileExists(t, cmd.Intermediates)

	cmd.Root = filepath.Join(dir, "root.pem")
	app.client.Err = assert.AnError
	require.ErrorIs(t, cmd.Run(app), assert.AnError)
	assert.NoFileExists(t, cmd.Certificate)
	assert.NoFileExists(t, cmd.Intermediates)
	assert.NoFileExists(t, cmd.Root)

	execute := admin.CeremonyExecuteCmd{SignedFiles: cmd.SignedFiles}
	response := &pb.ExecuteCeremonyResponse{IssuerCertificate: signed}
	app.client.SetResponses([]proto.Message{
		&pb.Ceremony{Type: pb.CeremonyType_IssuerCertificate},
		response,
	})
	require.NoError(t, execute.Run(app))
	assert.Same(t, response, app.printed)
	assert.Equal(t, 2, app.client.Index)
	for path, want := range map[string]string{
		cmd.Certificate:   "leaf\n",
		cmd.Intermediates: "",
		cmd.Root:          "root\n",
	} {
		got, err := os.ReadFile(path)
		require.NoError(t, err)
		assert.Equal(t, want, string(got))
	}
}
