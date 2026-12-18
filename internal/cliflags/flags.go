package cliflags

import (
	"os"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/clioutput"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/x/fileutil/resolve"
	"github.com/effective-security/xpki/v2/certutil"
)

// PageFlags are the pagination flags of a list
type PageFlags struct {
	Limit  uint32 `help:"the maximum number of records to return"`
	Cursor string `help:"the cursor of the previous page; empty for the first page"`
}

// IssuerSettings are the runtime settings of an issuer: the URL templates
// of the certificates it issues, the CRL and OCSP timings and the profiles
// it may sign
type IssuerSettings struct {
	AiaURL                 string   `name:"aia-url" help:"the AIA issuer URL template; :ISSUER_ID is replaced with the issuer key identifier. 'ca metadata' prints the templates the server offers and accepts for the three URLs"`
	CrlURL                 string   `name:"crl-url" help:"the CRL distribution point URL template, with :ISSUER_ID"`
	OcspURL                string   `name:"ocsp-url" help:"the OCSP URL template, with :ISSUER_ID"`
	CrlExpiry              string   `help:"the validity of a CRL, e.g. 48h"`
	CrlRenewal             string   `help:"how long before its next update a CRL is renewed, e.g. 12h"`
	OcspExpiry             string   `help:"the validity of an OCSP response, e.g. 1h"`
	OcspProfile            string   `help:"the profile of the delegated OCSP responder certificate; required with the OCSP URL"`
	AllowedProfiles        []string `help:"the profiles the issuer may sign; required for the profiles bound to any issuer"`
	OmitDisabledExtensions bool     `help:"drop the extensions a profile does not allow instead of failing the request"`
}

// Config returns the settings as the API carries them, or nil when none is
// set
func (f *IssuerSettings) Config() *pb.IssuerConfig {
	if f.AiaURL == "" && f.CrlURL == "" && f.OcspURL == "" &&
		f.CrlExpiry == "" && f.CrlRenewal == "" && f.OcspExpiry == "" &&
		f.OcspProfile == "" && len(f.AllowedProfiles) == 0 && !f.OmitDisabledExtensions {
		return nil
	}
	return &pb.IssuerConfig{
		AiaURL:                 f.AiaURL,
		OcspURL:                f.OcspURL,
		CrlURL:                 f.CrlURL,
		CrlExpiry:              f.CrlExpiry,
		CrlRenewal:             f.CrlRenewal,
		OcspExpiry:             f.OcspExpiry,
		DelegatedOcspProfile:   f.OcspProfile,
		AllowedProfiles:        f.AllowedProfiles,
		OmitDisabledExtensions: f.OmitDisabledExtensions,
	}
}

// SubjectFlags are the subject of an issuer certificate
type SubjectFlags struct {
	CN           string `name:"cn" help:"the common name of the subject"`
	Organization string `help:"the organization of the subject"`
	Unit         string `help:"the organizational unit of the subject"`
	Country      string `help:"the country of the subject"`
	State        string `help:"the state or province of the subject"`
	Locality     string `help:"the locality of the subject"`
}

// Subject returns the subject as the API carries it, or nil when no field
// is set
func (f *SubjectFlags) Subject() *pb.X509Subject {
	if f.CN == "" && f.Organization == "" && f.Unit == "" && f.Country == "" && f.State == "" && f.Locality == "" {
		return nil
	}
	res := &pb.X509Subject{
		CommonName: f.CN,
	}
	if f.Organization != "" || f.Unit != "" || f.Country != "" || f.State != "" || f.Locality != "" {
		res.Names = []*pb.X509Name{{
			Country:            f.Country,
			State:              f.State,
			Locality:           f.Locality,
			Organisation:       f.Organization,
			OrganisationalUnit: f.Unit,
		}}
	}
	return res
}

// KeyFlags select the key of a new issuer
type KeyFlags struct {
	KeyAlgo     string `help:"the key algorithm: ECDSA|RSA|ML-DSA; empty for the server default, ECDSA P-256"`
	KeySize     int32  `help:"the RSA key size in bits: 2048|3072|4096, the ECDSA curve size: 256|384, or the ML-DSA parameter set: 44|65|87"`
	KeyProvider string `help:"the name of the key provider, as 'ca providers' lists it; empty for the first one that takes the type"`
}

// Spec returns the key specification as the API carries it, or nil for the
// server default
func (f *KeyFlags) Spec() *pb.KeySpec {
	if f.KeyAlgo == "" && f.KeySize == 0 {
		return nil
	}
	return &pb.KeySpec{
		Algo: f.KeyAlgo,
		Size: f.KeySize,
	}
}

// ProfileSource is the source of a profile that `ca profile register`
// creates or replaces: a file in the YAML shape of the profiles of a
// ca-config file, or a template of the profile catalog of the server, with
// the label, the issuer, the description and the expiry the flags give
type ProfileSource struct {
	File        string `xor:"source" required:"" help:"the YAML file of the profile"`
	Template    string `xor:"source" required:"" help:"the template of the profile catalog to copy, as 'ca profile templates' lists it"`
	Label       string `help:"the label of the profile; the file name without its extension, or the name of the template, when empty"`
	Issuer      string `help:"the label of the issuer the profile binds to, or * for any issuer that allows it; replaces the issuer label of the file or the template"`
	Description string `help:"the description of the copy of a template; the one of the template when empty"`
	Expiry      string `help:"the validity of the certificates of the copy of a template, e.g. 2160h; the one of the template when empty"`
}

// Profile returns the template to copy and the profile to register: for a
// template, only what the flags change, since the server copies it; for a
// file, the definition read and validated as the service validates it, so
// a mistake is reported before anything is sent
func (f *ProfileSource) Profile() (template string, profile *pb.CertProfile, err error) {
	switch {
	case f.Template != "":
		return f.Template, &pb.CertProfile{
			Label:       f.Label,
			IssuerLabel: f.Issuer,
			Description: f.Description,
			Expiry:      f.Expiry,
		}, nil
	case f.File != "":
		if f.Description != "" || f.Expiry != "" {
			return "", nil, errors.New("--description and --expiry change the copy of a template: edit the file instead")
		}
		def, err := LoadProfile(f.File, f.Label)
		if err != nil {
			return "", nil, err
		}
		if f.Issuer != "" {
			def.IssuerLabel = f.Issuer
		}
		if def.IssuerLabel == "" {
			return "", nil, errors.Errorf("profile %s: the issuer label is required: issuer_label of the file, or --issuer", def.Label)
		}
		return "", def, nil
	default:
		return "", nil, errors.New("the profile file or the template is required: --file or --template")
	}
}

// LoadProfile reads a profile definition from a file of the caller, with ~
// expanded, in the YAML shape of the profiles of a ca-config file
// (authority.CertProfile), under the label, or the file name without its
// extension when the label is empty
func LoadProfile(file, label string) (*pb.CertProfile, error) {
	return pbconv.LoadProfile(resolve.ExpandPath(file), label)
}

// SignedFiles are the files a signing step writes for the tier that
// activates its issuer with them: the certificate, the CA certificates
// between it and the root, and the root. A file that exists is never
// replaced.
type SignedFiles struct {
	Certificate   string `help:"the PEM file to write the signed certificate to"`
	Intermediates string `help:"the PEM file to write the CA certificates between the certificate and the root to; it is empty when the root signed"`
	Root          string `help:"the PEM file to write the root certificate to"`
}

// Named reports that a file is named
func (f *SignedFiles) Named() bool {
	return f.Certificate != "" || f.Intermediates != "" || f.Root != ""
}

// Reserve requires all three files before the signing step and reserves
// them; the caller defers Release
func (f *SignedFiles) Reserve() (*clioutput.Files, error) {
	if f.Certificate == "" || f.Intermediates == "" || f.Root == "" {
		return nil, errors.New("the files of the signed certificate are required: --certificate, --intermediates and --root")
	}
	return clioutput.Reserve(f.Certificate, f.Intermediates, f.Root)
}

// WriteSigned writes the certificate of a signing step to the reserved
// files, and keeps the certificate ID in the error for recovery
func WriteSigned(files *clioutput.Files, res *pb.IssuerCertificateResponse) error {
	cert := res.GetCertificate()
	if cert == nil || cert.Pem == "" {
		return errors.New("the answer has no certificate")
	}
	err := files.Write(cert.Pem, res.Intermediates, res.Root)
	if err != nil {
		return errors.Wrapf(err, "certificate %s was issued but could not be saved", cert.ID)
	}
	return nil
}

// ReadPEM returns the content of a PEM file of the caller, with ~
// expanded; an empty path is an empty content
func ReadPEM(path, what string) (string, error) {
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(resolve.ExpandPath(path))
	if err != nil {
		return "", errors.WithMessagef(err, "unable to read the %s", what)
	}
	return strings.TrimSpace(string(data)), nil
}

// CheckCertificateDigest returns an error when the SHA-256 of the PEM
// encoded certificate is not the expected one, as the people of the tier
// that signed it gave it; an empty digest is not compared
func CheckCertificateDigest(certPEM, expected string) error {
	want := model.NormalizeDigest(expected)
	if want == "" {
		return nil
	}
	crt, err := certutil.ParseFromPEM([]byte(certPEM))
	if err != nil {
		return errors.WithMessage(err, "unable to parse the certificate")
	}
	if got := certutil.SHA256Hex(crt.Raw); got != want {
		return errors.Errorf("the SHA-256 of the certificate does not match: the file has %s", got)
	}
	return nil
}
