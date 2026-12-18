package ca_test

import (
	"context"
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/trustyca/api/cli/command"
	"github.com/effective-security/trustyca/api/cli/command/ca"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
)

type signApp struct {
	command.App
	client  pb.CAServer
	printed any
}

func (a *signApp) CAClient() (pb.CAServer, error) { return a.client, nil }
func (a *signApp) Context() context.Context       { return context.Background() }
func (a *signApp) Print(v any) error              { a.printed = v; return nil }

type signServer struct {
	pb.UnimplementedCAServer
	sign func() (*pb.CertificateResponse, error)
}

func (s *signServer) SignCertificate(context.Context, *pb.SignCertificateRequest) (*pb.CertificateResponse, error) {
	return s.sign()
}

func TestCertSignOutput(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	csr := filepath.Join(dir, "request.pem")
	require.NoError(t, os.WriteFile(csr, []byte("request"), 0600))
	cmd := ca.CertSignCmd{Csr: csr, Out: filepath.Join(dir, "missing", "out.pem")}
	client := new(signServer)
	app := &signApp{client: client}
	client.sign = func() (*pb.CertificateResponse, error) {
		t.Fatal("signing before all output paths are reserved")
		return nil, nil
	}
	require.ErrorIs(t, cmd.Run(app), os.ErrNotExist)
	cmd.Out = filepath.Join(dir, "out.pem")
	client.sign = func() (*pb.CertificateResponse, error) {
		require.FileExists(t, cmd.Out)
		return nil, assert.AnError
	}
	require.ErrorIs(t, cmd.Run(app), assert.AnError)
	assert.NoFileExists(t, cmd.Out)

	issued := &pb.CertificateResponse{Certificate: &pb.Certificate{ID: "715", Pem: "issued certificate"}}
	client.sign = func() (*pb.CertificateResponse, error) {
		// The original descriptor stays writable, but its name now points elsewhere.
		require.NoError(t, os.Rename(cmd.Out, cmd.Out+".moved"))
		require.NoError(t, os.WriteFile(cmd.Out, []byte("replacement"), 0600))
		return issued, nil
	}
	require.ErrorContains(t, cmd.Run(app), "certificate 715 was issued but could not be saved")
	assert.Same(t, issued, app.printed)
	got, err := os.ReadFile(cmd.Out)
	require.NoError(t, err)
	assert.Equal(t, "replacement", string(got))
}
