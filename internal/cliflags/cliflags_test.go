package cliflags_test

import (
	"os"
	"path/filepath"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/cliflags"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

func TestParse(t *testing.T) {
	t.Parallel()
	tcases := []struct {
		name  string
		parse func(string) (any, error)
		val   string
		exp   any
		err   string
	}{
		{"issuer status empty", wrap(cliflags.ParseIssuerStatus), "", pb.IssuerStatus_Unknown, ""},
		{"issuer status", wrap(cliflags.ParseIssuerStatus), "External", pb.IssuerStatus_External, ""},
		{"issuer status invalid", wrap(cliflags.ParseIssuerStatus), "Nope", nil, "invalid status: Nope"},
		{"type empty", wrap(cliflags.ParseAuthorityType), "", pb.AuthorityType_Unknown, ""},
		{"type", wrap(cliflags.ParseAuthorityType), "Intermediate", pb.AuthorityType_Intermediate, ""},
		{"type invalid", wrap(cliflags.ParseAuthorityType), "Nope", nil, "invalid type: Nope"},
		{"required type", wrap(cliflags.ParseRequiredAuthorityType), "Root", pb.AuthorityType_Root, ""},
		{"required type empty", wrap(cliflags.ParseRequiredAuthorityType), "", nil, "type is required"},
		{"required type invalid", wrap(cliflags.ParseRequiredAuthorityType), "Nope", nil, "invalid type: Nope"},
		{"ceremony status", wrap(cliflags.ParseCeremonyStatus), "Approved", pb.CeremonyStatus_Approved, ""},
		{"ceremony status empty", wrap(cliflags.ParseCeremonyStatus), "", pb.CeremonyStatus_Unknown, ""},
		{"ceremony status invalid", wrap(cliflags.ParseCeremonyStatus), "Nope", nil, "invalid status: Nope"},
		{"ceremony type", wrap(cliflags.ParseCeremonyType), "PolicyChange", pb.CeremonyType_PolicyChange, ""},
		{"ceremony type empty", wrap(cliflags.ParseCeremonyType), "", pb.CeremonyType_Unknown, ""},
		{"ceremony type invalid", wrap(cliflags.ParseCeremonyType), "Nope", nil, "invalid type: Nope"},
		{"certificate status", wrap(cliflags.ParseCertificateStatus), "Revoked", pb.CertificateStatus_Revoked, ""},
		{"certificate status empty", wrap(cliflags.ParseCertificateStatus), "", pb.CertificateStatus_Unknown, ""},
		{"certificate status invalid", wrap(cliflags.ParseCertificateStatus), "Nope", nil, "invalid status: Nope"},
		{"reason empty", wrap(cliflags.ParseReason), "", pb.ReasonCode_Unspecified, ""},
		{"reason unspecified", wrap(cliflags.ParseReason), "Unspecified", pb.ReasonCode_Unspecified, ""},
		{"reason", wrap(cliflags.ParseReason), "KeyCompromise", pb.ReasonCode_KeyCompromise, ""},
		{"reason invalid", wrap(cliflags.ParseReason), "Nope", nil, "invalid reason: Nope"},
		{"trust empty", wrap(cliflags.ParseTrust), "", pb.Trust_Any, ""},
		{"trust", wrap(cliflags.ParseTrust), "Private", pb.Trust_Private, ""},
		{"trust invalid", wrap(cliflags.ParseTrust), "Nope", nil, "invalid trust: Nope"},
	}
	for _, tc := range tcases {
		t.Run(tc.name, func(t *testing.T) {
			got, err := tc.parse(tc.val)
			if tc.err != "" {
				assert.EqualError(t, err, tc.err)
				return
			}
			require.NoError(t, err)
			assert.Equal(t, tc.exp, got)
		})
	}
}

// wrap makes a parser of an enum a parser of the table
func wrap[T any](parse func(string) (T, error)) func(string) (any, error) {
	return func(val string) (any, error) {
		return parse(val)
	}
}

func TestFlagGroups(t *testing.T) {
	t.Parallel()
	// no flag is no value: the server defaults apply
	assert.Nil(t, (&cliflags.IssuerSettings{}).Config())
	assert.Nil(t, (&cliflags.SubjectFlags{}).Subject())
	assert.Nil(t, (&cliflags.KeyFlags{}).Spec())
	assert.False(t, (&cliflags.SignedFiles{}).Named())

	assert.True(t, proto.Equal(&pb.IssuerConfig{OmitDisabledExtensions: true},
		(&cliflags.IssuerSettings{OmitDisabledExtensions: true}).Config()))
	assert.True(t, proto.Equal(&pb.X509Subject{CommonName: "Corp CA"},
		(&cliflags.SubjectFlags{CN: "Corp CA"}).Subject()), "a common name alone has no names")
	assert.True(t, proto.Equal(&pb.X509Subject{Names: []*pb.X509Name{{Locality: "Lisbon"}}},
		(&cliflags.SubjectFlags{Locality: "Lisbon"}).Subject()))
	assert.True(t, proto.Equal(&pb.KeySpec{Algo: "ML-DSA", Size: 65},
		(&cliflags.KeyFlags{KeyAlgo: "ML-DSA", KeySize: 65, KeyProvider: "root"}).Spec()))

	_, err := (&cliflags.SignedFiles{Root: "root.pem"}).Reserve()
	assert.EqualError(t, err, "the files of the signed certificate are required: --certificate, --intermediates and --root")
}

func TestProfileSource(t *testing.T) {
	t.Parallel()
	template, profile, err := (&cliflags.ProfileSource{Template: "server", Label: "web", Issuer: "l2"}).Profile()
	require.NoError(t, err)
	assert.Equal(t, "server", template)
	assert.True(t, proto.Equal(&pb.CertProfile{Label: "web", IssuerLabel: "l2"}, profile))

	file := filepath.Join("..", "..", "etc", "dev", "profiles", "server.yaml")
	template, profile, err = (&cliflags.ProfileSource{File: file, Issuer: "l2"}).Profile()
	require.NoError(t, err)
	assert.Empty(t, template)
	assert.Equal(t, "server", profile.Label)
	assert.Equal(t, "l2", profile.IssuerLabel)

	_, _, err = (&cliflags.ProfileSource{File: file}).Profile()
	assert.EqualError(t, err, "profile server: the issuer label is required: issuer_label of the file, or --issuer")
	_, _, err = (&cliflags.ProfileSource{File: file, Expiry: "1h"}).Profile()
	assert.EqualError(t, err, "--description and --expiry change the copy of a template: edit the file instead")
	_, _, err = (&cliflags.ProfileSource{}).Profile()
	assert.EqualError(t, err, "the profile file or the template is required: --file or --template")
	_, _, err = (&cliflags.ProfileSource{File: filepath.Join(t.TempDir(), "missing.yaml")}).Profile()
	assert.ErrorContains(t, err, "unable to read profile missing")
}

func TestReadPEM(t *testing.T) {
	t.Parallel()
	got, err := cliflags.ReadPEM("", "root")
	require.NoError(t, err)
	assert.Empty(t, got)

	file := filepath.Join(t.TempDir(), "root.pem")
	require.NoError(t, os.WriteFile(file, []byte("\n-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----\n\n"), 0600))
	got, err = cliflags.ReadPEM(file, "root")
	require.NoError(t, err)
	assert.Equal(t, "-----BEGIN CERTIFICATE-----\nMIIB\n-----END CERTIFICATE-----", got)

	_, err = cliflags.ReadPEM(filepath.Join(t.TempDir(), "missing.pem"), "root")
	assert.ErrorContains(t, err, "unable to read the root")
	assert.ErrorIs(t, err, os.ErrNotExist)

	// an empty digest is not compared, and a digest needs a certificate
	require.NoError(t, cliflags.CheckCertificateDigest("not a certificate", ""))
	assert.ErrorContains(t, cliflags.CheckCertificateDigest("not a certificate", "00ff"), "unable to parse the certificate")
}
