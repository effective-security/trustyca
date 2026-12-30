package ca_test

import (
	"crypto/x509"
	"encoding/asn1"
	"os"
	"path/filepath"
	"sync"
	"testing"

	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/oid"
	"github.com/stretchr/testify/assert"
	"github.com/stretchr/testify/require"
	"google.golang.org/protobuf/proto"
)

// devCatalogDir is the profile catalog of the dev instance
const devCatalogDir = "../../etc/dev/profiles"

// serverTemplate is a template of the tests
func serverTemplate() *pb.CertProfile {
	return &pb.CertProfile{
		Label:             "server",
		Description:       "TLS server certificate",
		Usages:            []string{"signing", "server auth"},
		Expiry:            "2160h",
		Backdate:          "30m",
		AllowedExtensions: []string{"2.5.29.17"},
		AllowedFields:     &pb.CSRAllowedFields{Subject: true, Dns: true},
		Policies:          []*pb.CertificatePolicy{{ID: "1.2.3.4"}},
		PoliciesCritical:  true,
	}
}

func TestNewCatalog(t *testing.T) {
	t.Parallel()
	ocsp := &pb.CertProfile{
		Label:       " ocsp ",
		IssuerLabel: " * ",
		Usages:      []string{"digital signature", "ocsp signing"},
		Expiry:      "168h",
		OcspNoCheck: true,
		// what a row has is not of a template
		ID:        "5",
		OrgID:     "1",
		ProjectID: "201",
		Template:  "other",
		Status:    pb.ItemStatus_Inactive,
		CreatedAt: "2026-01-01T00:00:00Z",
		UpdatedAt: "2026-01-01T00:00:00Z",
	}
	given := []*pb.CertProfile{serverTemplate(), ocsp}
	catalog, err := ca.NewCatalog(given)
	require.NoError(t, err)
	assert.Equal(t, 2, catalog.Len())

	templates := catalog.Templates()
	require.Len(t, templates, 2)
	assert.Equal(t, "ocsp", templates[0].Label, "in the order of the labels")
	assert.Equal(t, "server", templates[1].Label)
	assert.True(t, proto.Equal(&pb.CertProfile{
		Label:       "ocsp",
		IssuerLabel: "*",
		Usages:      []string{"digital signature", "ocsp signing"},
		Expiry:      "168h",
		OcspNoCheck: true,
	}, templates[0]), "a template has no identity: %v", templates[0])
	// the catalog keeps its own copies
	assert.Equal(t, " ocsp ", ocsp.Label, "the given template is not changed")
	given[0].Usages[0] = "changed"
	templates[1].Usages[1] = "changed"
	templates[1].AllowedFields.Dns = false
	server, err := catalog.Template("server")
	require.NoError(t, err)
	assert.True(t, proto.Equal(serverTemplate(), server), "%v", server)

	_, err = catalog.Template("nope")
	require.ErrorIs(t, err, ca.ErrTemplateNotFound)
	assert.EqualError(t, err, "nope: profile template not found")
	_, err = catalog.Template("")
	assert.ErrorIs(t, err, ca.ErrTemplateNotFound)
	_, err = catalog.Template("Server")
	assert.ErrorIs(t, err, ca.ErrTemplateNotFound, "the name is exact")

	// a deployment without a catalog has an empty one
	var none *ca.Catalog
	assert.Equal(t, 0, none.Len())
	assert.Empty(t, none.Templates())
	assert.NotNil(t, none.Templates())
	_, err = none.Template("server")
	assert.ErrorIs(t, err, ca.ErrTemplateNotFound)
	_, err = none.Profile("server", nil)
	assert.ErrorIs(t, err, ca.ErrTemplateNotFound)
	empty, err := ca.NewCatalog(nil)
	require.NoError(t, err)
	assert.Equal(t, 0, empty.Len())

	for _, tc := range []struct {
		name      string
		templates []*pb.CertProfile
		exp       string
	}{
		{"nil", []*pb.CertProfile{nil}, "profile template is required"},
		{"no name", []*pb.CertProfile{{Label: " ", Expiry: "1h"}}, "profile template has no name"},
		{"long name", []*pb.CertProfile{{Label: string(make([]byte, 65))}}, "profile template name is longer than 64"},
		{"long issuer", []*pb.CertProfile{{Label: "a", IssuerLabel: string(make([]byte, 65))}}, "profile template a: issuer label is longer than 64"},
		{"invalid", []*pb.CertProfile{{Label: "a", Expiry: "soon"}}, "profile template a: "},
		{"usage", []*pb.CertProfile{{Label: "a", Usages: []string{"flying"}}}, "profile template a: "},
		{"duplicate", []*pb.CertProfile{serverTemplate(), serverTemplate()}, "duplicate profile template: server"},
	} {
		_, err := ca.NewCatalog(tc.templates)
		require.Error(t, err, tc.name)
		assert.Contains(t, err.Error(), tc.exp, tc.name)
	}
}

// TestCatalog_Profile covers the copy of a template an org registers: the
// template with the fields the request sets
func TestCatalog_Profile(t *testing.T) {
	t.Parallel()
	catalog, err := ca.NewCatalog([]*pb.CertProfile{serverTemplate()})
	require.NoError(t, err)

	// without changes the copy is the template, named after it
	def, err := catalog.Profile("server", nil)
	require.NoError(t, err)
	exp := serverTemplate()
	exp.Template = "server"
	assert.True(t, proto.Equal(exp, def), "%v", def)
	def, err = catalog.Profile("server", &pb.CertProfile{})
	require.NoError(t, err)
	assert.True(t, proto.Equal(exp, def), "%v", def)

	// a field that is set replaces the one of the template whole
	changes := &pb.CertProfile{
		Label:         "web",
		IssuerLabel:   "issuing",
		Expiry:        "720h",
		Usages:        []string{"signing"},
		AllowedFields: &pb.CSRAllowedFields{Subject: true},
		AllowedDns:    `^.*\.example\.com$`,
		// what a row has is not the caller's to set
		ID:        "5",
		OrgID:     "9",
		ProjectID: "201",
		Template:  "other",
		CreatedAt: "2026-01-01T00:00:00Z",
		UpdatedAt: "2026-01-01T00:00:00Z",
		Status:    pb.ItemStatus_Inactive,
	}
	def, err = catalog.Profile("server", changes)
	require.NoError(t, err)
	assert.True(t, proto.Equal(&pb.CertProfile{
		Label:       "web",
		IssuerLabel: "issuing",
		Description: "TLS server certificate",
		Usages:      []string{"signing"},
		Expiry:      "720h",
		Backdate:    "30m",
		// a list and a message are replaced, not merged
		AllowedExtensions: []string{"2.5.29.17"},
		AllowedFields:     &pb.CSRAllowedFields{Subject: true},
		AllowedDns:        `^.*\.example\.com$`,
		Policies:          []*pb.CertificatePolicy{{ID: "1.2.3.4"}},
		// a false flag is not set: it keeps the template's
		PoliciesCritical: true,
		Template:         "server",
		// the status of a row is the request's
		Status: pb.ItemStatus_Inactive,
	}, def), "%v", def)

	// the copy shares nothing with the request or the catalog
	changes.Usages[0] = "changed"
	changes.AllowedFields.Subject = false
	def.Policies[0].ID = "9.9.9"
	def.AllowedExtensions[0] = "changed"
	assert.Equal(t, []string{"signing"}, def.Usages)
	assert.True(t, def.AllowedFields.Subject)
	again, err := catalog.Profile("server", nil)
	require.NoError(t, err)
	assert.True(t, proto.Equal(exp, again), "the catalog is not changed: %v", again)

	_, err = catalog.Profile("nope", changes)
	assert.ErrorIs(t, err, ca.ErrTemplateNotFound)
}

// TestCatalog_Race reads the catalog from many goroutines, as the requests
// of a server do: it does not change after it is built
func TestCatalog_Race(t *testing.T) {
	t.Parallel()
	catalog, err := ca.NewCatalog([]*pb.CertProfile{serverTemplate()})
	require.NoError(t, err)
	var wg sync.WaitGroup
	for i := range 16 {
		wg.Go(func() {
			for range 100 {
				def, err := catalog.Profile("server", &pb.CertProfile{IssuerLabel: "issuing", Usages: []string{"signing"}})
				if assert.NoError(t, err) {
					def.Usages[0] = "mine"
					def.Policies[0].ID = "9.9.9"
				}
				templates := catalog.Templates()
				if assert.Len(t, templates, 1) {
					assert.Equal(t, []string{"signing", "server auth"}, templates[0].Usages, i)
					templates[0].Usages[0] = "mine"
				}
			}
		})
	}
	wg.Wait()
}

func TestLoadCatalog(t *testing.T) {
	t.Parallel()
	dir := t.TempDir()
	_, err := ca.LoadCatalog(dir, nil)
	assert.ErrorContains(t, err, "no profile files in")

	require.NoError(t, os.WriteFile(filepath.Join(dir, "server.yaml"), []byte("expiry: 24h\nusages:\n  - signing\n"), 0600))
	catalog, err := ca.LoadCatalog(dir, nil)
	require.NoError(t, err)
	assert.Equal(t, 1, catalog.Len())

	// a template that does not validate fails the catalog
	require.NoError(t, os.WriteFile(filepath.Join(dir, "bad.yaml"), []byte("expiry: 24h\nusages:\n  - flying\n"), 0600))
	_, err = ca.LoadCatalog(dir, nil)
	assert.ErrorContains(t, err, "profile bad")
}

// TestCatalog_Dev checks the catalog of the dev instance: every template
// validates, and each has the one purpose its name says
func TestCatalog_Dev(t *testing.T) {
	t.Parallel()
	catalog, err := ca.LoadCatalog(devCatalogDir, nil)
	require.NoError(t, err)

	type shape struct {
		issuer  string
		isCA    bool
		pathLen int32
		usages  []string
	}
	certSign := []string{"cert sign", "crl sign"}
	exp := map[string]shape{
		"root_ca":             {issuer: "*", isCA: true, pathLen: 2, usages: certSign},
		"l1_ca":               {isCA: true, pathLen: 1, usages: certSign},
		"issuing_ca":          {isCA: true, pathLen: 0, usages: certSign},
		"server":              {usages: []string{"signing", "server auth"}},
		"client":              {usages: []string{"signing", "client auth"}},
		"peer":                {usages: []string{"signing", "server auth", "client auth"}},
		"ocsp":                {issuer: "*", usages: []string{"digital signature", "ocsp signing"}},
		"code_sign":           {usages: []string{"signing", "code signing"}},
		"timestamp":           {usages: []string{"signing", "timestamping"}},
		"data_encryption":     {usages: []string{"key encipherment", "data encipherment"}},
		"shaken_root_ca":      {issuer: "*", isCA: true, pathLen: 2, usages: []string{"cert sign"}},
		"shaken_ca":           {isCA: true, pathLen: 1, usages: []string{"cert sign"}},
		"shaken":              {usages: []string{"digital signature"}},
		"shaken_delegated_ca": {isCA: true, pathLen: 0, usages: []string{"cert sign"}},
		"shaken_delegated":    {issuer: "*", usages: []string{"digital signature"}},
	}
	templates := catalog.Templates()
	got := map[string]shape{}
	for _, tpl := range templates {
		assert.NotEmpty(t, tpl.Description, tpl.Label)
		assert.NotEmpty(t, tpl.Expiry, tpl.Label)
		got[tpl.Label] = shape{
			issuer:  tpl.IssuerLabel,
			isCA:    tpl.CAConstraint.GetIsCA(),
			pathLen: tpl.CAConstraint.GetMaxPathLen(),
			usages:  tpl.Usages,
		}
		// an org copies every template into a profile of its own
		def, err := catalog.Profile(tpl.Label, &pb.CertProfile{IssuerLabel: "issuing"})
		require.NoError(t, err, tpl.Label)
		_, err = pbconv.ProfileFromPb(def)
		require.NoError(t, err, tpl.Label)
		_, err = model.NewCertificateProfile(xdb.NewID(1), xdb.ID(0), def)
		require.NoError(t, err, tpl.Label)
	}
	assert.Equal(t, exp, got)
}

// catalogProfile registers the copy of a template of the catalog in the org
// under the name of the template, bound to the issuer label
func (f *fixture) catalogProfile(catalog *ca.Catalog, orgID xdb.ID, template, issuerLabel string) *pb.CertProfile {
	f.t.Helper()
	def, err := catalog.Profile(template, &pb.CertProfile{IssuerLabel: issuerLabel})
	require.NoError(f.t, err)
	f.profile(orgID, xdb.ID(0), def)
	return def
}

// catalogRoot creates and registers a root of the org that signs itself
// with the copy of a template of the catalog
func (f *fixture) catalogRoot(catalog *ca.Catalog, orgID xdb.ID, template, label string, typ pb.AuthorityType_Enum) *model.Issuer {
	f.t.Helper()
	def := f.catalogProfile(catalog, orgID, template, "")
	profile, err := pbconv.ProfileFromPb(def)
	require.NoError(f.t, err)
	m, err := f.keys.NewRootIssuer(f.ctx, &ca.IssuerRequest{
		OrgID:    orgID,
		Label:    label,
		Type:     typ,
		Subject:  &csr.X509Subject{CommonName: label + " Root"},
		Provider: f.kp,
	}, template, profile)
	require.NoError(f.t, err)
	crt, err := certutil.ParseFromPEM([]byte(m.Pem))
	require.NoError(f.t, err)
	res, err := f.db.RegisterIssuer(f.ctx, m, model.NewRootCertificate(crt, orgID, pb.Trust_Private, m.Pem))
	require.NoError(f.t, err)
	return res
}

// certOf returns the certificate of an issuer row
func certOf(t *testing.T, row *model.Issuer) *x509.Certificate {
	t.Helper()
	crt, err := certutil.ParseFromPEM([]byte(row.Pem))
	require.NoError(t, err)
	return crt
}

// TestCatalog_Hierarchy builds the three tiers of an authority from the
// templates of the dev catalog, as an org does: a root, an L1 CA that
// signs CA certificates only, an issuing CA and a TLS certificate
func TestCatalog_Hierarchy(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	catalog, err := ca.LoadCatalog(devCatalogDir, nil)
	require.NoError(t, err)
	org := xdbID(1)

	root := f.catalogRoot(catalog, org, "root_ca", "root", pb.AuthorityType_Root)
	f.catalogProfile(catalog, org, "l1_ca", "root")
	l1 := f.child(root, "l1_ca", org, xdb.ID(0), "l1", pb.AuthorityType_Intermediate, nil)
	f.catalogProfile(catalog, org, "issuing_ca", "l1")
	issuing := f.child(l1, "issuing_ca", org, xdb.ID(0), "issuing", pb.AuthorityType_Issuing, nil)
	f.catalogProfile(catalog, org, "server", "issuing")

	caUsage := x509.KeyUsageCertSign | x509.KeyUsageCRLSign
	rootCert, l1Cert, issuingCert := certOf(t, root), certOf(t, l1), certOf(t, issuing)
	for _, tc := range []struct {
		crt     *x509.Certificate
		pathLen int
		issuer  *x509.Certificate
	}{
		{rootCert, 2, rootCert},
		{l1Cert, 1, rootCert},
		{issuingCert, 0, l1Cert},
	} {
		name := tc.crt.Subject.CommonName
		assert.True(t, tc.crt.IsCA, name)
		assert.True(t, tc.crt.BasicConstraintsValid, name)
		assert.Equal(t, tc.pathLen, tc.crt.MaxPathLen, name)
		assert.Equal(t, tc.pathLen == 0, tc.crt.MaxPathLenZero, name)
		assert.Equal(t, caUsage, tc.crt.KeyUsage, "%s: a CA key signs certificates and CRLs only", name)
		assert.Empty(t, tc.crt.ExtKeyUsage, name)
		require.NoError(t, tc.crt.CheckSignatureFrom(tc.issuer), name)
	}
	// every tier signs its own CRL
	assert.True(t, root.CrlSign)
	assert.True(t, l1.CrlSign)
	assert.True(t, issuing.CrlSign)
	// a root names no address of an issuer certificate or a CRL: nothing
	// above it publishes one
	assert.Empty(t, rootCert.IssuingCertificateURL)
	assert.Empty(t, rootCert.CRLDistributionPoints)
	assert.Empty(t, rootCert.OCSPServer)
	// an issuing CA signs no CA certificate, whatever profile an org binds
	// to it: its path length is zero
	sub, err := catalog.Profile("l1_ca", &pb.CertProfile{Label: "sub_ca", IssuerLabel: "issuing"})
	require.NoError(t, err)
	assert.Equal(t, "l1_ca", sub.Template)
	f.profile(org, xdb.ID(0), sub)
	res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: "sub_ca", IssuerLabel: "issuing"})
	require.NoError(t, err)
	_, err = f.keys.NewSignedIssuer(f.ctx, &ca.IssuerRequest{
		OrgID:    org,
		Label:    "below",
		Type:     pb.AuthorityType_Issuing,
		Subject:  &csr.X509Subject{CommonName: "below"},
		Provider: f.kp,
	}, res)
	require.Error(t, err)
	assert.Contains(t, err.Error(), "disallows a subordinate CA")

	res, err = f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: "server"})
	require.NoError(t, err)
	crt, _, err := res.Issuer.Sign(t.Context(), csr.SignRequest{
		Request: newCSR(t, "www.example.com"),
		Profile: res.ProfileName,
		SAN:     []string{"www.example.com"},
	})
	require.NoError(t, err)
	assert.False(t, crt.IsCA)
	assert.Equal(t, x509.KeyUsageDigitalSignature, crt.KeyUsage)
	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth}, crt.ExtKeyUsage)
	assert.Equal(t, []string{"www.example.com"}, crt.DNSNames)
	roots, inters := x509.NewCertPool(), x509.NewCertPool()
	roots.AddCert(rootCert)
	inters.AddCert(l1Cert)
	inters.AddCert(issuingCert)
	_, err = crt.Verify(x509.VerifyOptions{
		Roots:         roots,
		Intermediates: inters,
		DNSName:       "www.example.com",
		KeyUsages:     []x509.ExtKeyUsage{x509.ExtKeyUsageServerAuth},
	})
	require.NoError(t, err, "the chain of three tiers verifies")
}

// TestCatalog_Timestamp signs with the timestamp template of the dev
// catalog: the certificate of a time stamping authority has the single
// extended key usage timeStamping, in a critical extension (RFC 3161
// section 2.3)
func TestCatalog_Timestamp(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	catalog, err := ca.LoadCatalog(devCatalogDir, nil)
	require.NoError(t, err)
	org := xdbID(1)
	f.catalogRoot(catalog, org, "root_ca", "root", pb.AuthorityType_Root)
	f.catalogProfile(catalog, org, "timestamp", "root")

	res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: "timestamp"})
	require.NoError(t, err)
	crt, _, err := res.Issuer.Sign(t.Context(), csr.SignRequest{
		Request: newCSR(t, "tsa.example.com"),
		Profile: res.ProfileName,
	})
	require.NoError(t, err)
	assert.False(t, crt.IsCA)
	assert.Equal(t, x509.KeyUsageDigitalSignature, crt.KeyUsage)
	assert.Equal(t, []x509.ExtKeyUsage{x509.ExtKeyUsageTimeStamping}, crt.ExtKeyUsage)
	assert.Empty(t, crt.UnknownExtKeyUsage)
	var critical []bool
	for _, ext := range crt.Extensions {
		if ext.Id.Equal(oid.ExtensionExtendedKeyUsage) {
			critical = append(critical, ext.Critical)
		}
	}
	assert.Equal(t, []bool{true}, critical, "one extended key usage extension, and it is critical")
}

// findExtension returns the value of an extension of a certificate
func findExtension(crt *x509.Certificate, id asn1.ObjectIdentifier) []byte {
	for _, ext := range crt.Extensions {
		if ext.Id.Equal(id) {
			return ext.Value
		}
	}
	return nil
}

// TestCatalog_Shaken builds a STIR/SHAKEN authority from the templates of
// the dev catalog and checks the certificates against ATIS-1000080 clause
// 6.4.1: the key usages, the CRL of the policy administrator with its
// issuer, the certificate policy and the TNAuthList
func TestCatalog_Shaken(t *testing.T) {
	t.Parallel()
	f := newFixture(t)
	catalog, err := ca.LoadCatalog(devCatalogDir, nil)
	require.NoError(t, err)
	org := xdbID(1)
	const (
		crlURL    = "https://sti-pa.com/shaken/crl"
		crlIssuer = "CN=STI-PA CRL,O=STI-PA,C=US"
		policy    = "2.16.840.1.114569.1.1.1"
	)

	root := f.catalogRoot(catalog, org, "shaken_root_ca", "sti-root", pb.AuthorityType_Root)
	f.catalogProfile(catalog, org, "shaken_ca", "sti-root")
	sti := f.child(root, "shaken_ca", org, xdb.ID(0), "sti-ca", pb.AuthorityType_Shaken, nil)
	f.catalogProfile(catalog, org, "shaken", "sti-ca")
	rootCert, stiCert := certOf(t, root), certOf(t, sti)

	// the CRL of the policy administrator, named with its issuer
	checkCRL := func(crt *x509.Certificate) {
		t.Helper()
		name := crt.Subject.CommonName
		der := findExtension(crt, oid.ExtensionCRLDistributionPoints)
		require.NotNil(t, der, name)
		var points oid.CRLDistributionPoints
		require.NoError(t, points.UnmarshalDER(der), name)
		require.Len(t, points, 1, "%s: a single distribution point", name)
		require.Len(t, points[0].FullName, 1, name)
		assert.Equal(t, crlURL, points[0].FullName[0].URI, name)
		require.Len(t, points[0].CRLIssuer, 1, name)
		assert.Equal(t, crlIssuer, points[0].CRLIssuer[0].DirName, name)
		require.Len(t, crt.PolicyIdentifiers, 1, "%s: a single policy", name)
		assert.Equal(t, policy, crt.PolicyIdentifiers[0].String(), name)
		// no other address: the standard allows no other extension
		assert.Empty(t, crt.OCSPServer, name)
		assert.Empty(t, crt.IssuingCertificateURL, name)
		assert.Empty(t, crt.ExtKeyUsage, name)
	}

	// the root: keyCertSign alone, no CRL address and no policy
	assert.True(t, rootCert.IsCA)
	assert.Equal(t, x509.KeyUsageCertSign, rootCert.KeyUsage)
	assert.Nil(t, findExtension(rootCert, oid.ExtensionCRLDistributionPoints))
	assert.Empty(t, rootCert.PolicyIdentifiers)
	assert.Nil(t, findExtension(rootCert, oid.ExtensionTNAuthList))

	// the intermediate
	assert.True(t, stiCert.IsCA)
	assert.Equal(t, 1, stiCert.MaxPathLen)
	assert.Equal(t, x509.KeyUsageCertSign, stiCert.KeyUsage, "an STI-CA signs no CRL")
	assert.Nil(t, findExtension(stiCert, oid.ExtensionTNAuthList))
	require.NoError(t, stiCert.CheckSignatureFrom(rootCert))
	checkCRL(stiCert)

	// a STIR/SHAKEN authority publishes no CRL of its own: a run skips
	// its issuers without a failure
	assert.False(t, root.CrlSign)
	assert.False(t, sti.CrlSign)
	published, err := ca.NewCrlPublisher(f.db, f.registry).PublishCrls(f.ctx, &ca.PublishCrlsRequest{OrgID: org, Force: true})
	require.NoError(t, err)
	assert.Empty(t, published.Crls)
	assert.Zero(t, published.Failed)
	assert.Equal(t, 2, published.Skipped)

	// the STI certificate of a service provider
	res, err := f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: "shaken"})
	require.NoError(t, err)
	tnAuthList, err := csr.ParseObjectIdentifier(oid.ExtensionTNAuthList.String())
	require.NoError(t, err)
	crt, _, err := res.Issuer.Sign(t.Context(), csr.SignRequest{
		Request: newCSR(t, "SHAKEN 709J"),
		Profile: res.ProfileName,
		Extensions: []csr.X509Extension{{
			ID:      tnAuthList,
			Content: &oid.TNAuthList{{SPC: "709J"}},
		}},
	})
	require.NoError(t, err)
	assert.False(t, crt.IsCA)
	assert.True(t, crt.BasicConstraintsValid)
	assert.Equal(t, x509.KeyUsageDigitalSignature, crt.KeyUsage)
	assert.Empty(t, crt.DNSNames)
	require.NoError(t, crt.CheckSignatureFrom(stiCert))
	checkCRL(crt)
	der := findExtension(crt, oid.ExtensionTNAuthList)
	require.NotNil(t, der)
	var list oid.TNAuthList
	require.NoError(t, list.UnmarshalDER(der))
	require.Len(t, list, 1)
	assert.Equal(t, "709J", list[0].SPC)

	// a classical key only: P-256 or P-384
	_, _, err = res.Issuer.Sign(t.Context(), csr.SignRequest{
		Request: newMLDSACSR(t, "SHAKEN 709J"),
		Profile: res.ProfileName,
	})
	require.Error(t, err)
	assert.Contains(t, err.Error(), "public key algorithm ML-DSA is not allowed by profile")

	// the delegate tier: an intermediate with a TNAuthList of its own, and
	// the short-lived certificate of a customer under it
	f.catalogProfile(catalog, org, "shaken_delegated_ca", "sti-ca")
	res, err = f.registry.Resolve(f.ctx, &ca.ResolveRequest{OrgID: org, Profile: "shaken_delegated_ca"})
	require.NoError(t, err)
	delegate, _, err := res.Issuer.Sign(t.Context(), csr.SignRequest{
		Request: newCSR(t, "Delegate CA 709J"),
		Profile: res.ProfileName,
		Extensions: []csr.X509Extension{{
			ID:      tnAuthList,
			Content: &oid.TNAuthList{{SPC: "709J"}},
		}},
	})
	require.NoError(t, err)
	assert.True(t, delegate.IsCA)
	assert.True(t, delegate.MaxPathLenZero)
	assert.Equal(t, x509.KeyUsageCertSign, delegate.KeyUsage)
	assert.NotNil(t, findExtension(delegate, oid.ExtensionTNAuthList))
	checkCRL(delegate)
}
