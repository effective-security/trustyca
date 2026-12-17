package admin

import (
	"os"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/x/fileutil/resolve"
	"github.com/effective-security/xpki/v2/certutil"
)

// CACmd manages authorities through Admin. Operators name the target org
// explicitly for org operations. Lists default to every org.
type CACmd struct {
	Issuer    IssuerCmd       `cmd:"" help:"issuer commands"`
	Ceremony  CeremonyCmd     `cmd:"" help:"ceremony commands: the approvals of an operation on an authority"`
	Policy    PolicyCmd       `cmd:"" help:"approval policy commands: how many people an operation on an authority requires"`
	Providers KeyProvidersCmd `cmd:"" help:"list the available key providers, optionally filtered by org"`
	Profile   ProfileCmd      `cmd:"" help:"certificate profile commands"`
	Root      RootCmd         `cmd:"" help:"trust anchor commands"`
	Cert      CertCmd         `cmd:"" help:"certificate commands"`
	Crl       CrlCmd          `cmd:"" help:"CRL commands"`
	Summary   SummaryCmd      `cmd:"" help:"the counts of the issuers, certificates and CRLs of an org"`
}

// OrgScope names the org of a CA request, and its project when the rows
// belong to one
type OrgScope struct {
	Org     string `required:"" help:"the ID of the org"`
	Project string `help:"the ID of the project; empty for the org scope"`
}

// OrgFilter limits an operator list to one org or one project within it.
type OrgFilter struct {
	Org     string `help:"filter by org ID; omit for all orgs"`
	Project string `help:"filter by project ID within --org"`
}

// Validate rejects a project filter without the org that owns it.
func (f OrgFilter) Validate() error {
	if f.Project != "" && f.Org == "" {
		return errors.New("--project requires --org")
	}
	return nil
}

// PageFlags are the pagination flags of a list
type PageFlags struct {
	Limit  uint32 `help:"the maximum number of records to return"`
	Cursor string `help:"the cursor of the previous page; empty for the first page"`
}

// IssuerSettings are the runtime settings of an issuer: the URL templates
// of the certificates it issues, the CRL and OCSP timings and the profiles
// it may sign
type IssuerSettings struct {
	AiaURL                 string   `name:"aia-url" help:"the AIA issuer URL template; :ISSUER_ID is replaced with the issuer key identifier"`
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

// readPEM returns the content of a PEM file of the operator, with ~ expanded
func readPEM(path, what string) (string, error) {
	if path == "" {
		return "", nil
	}
	data, err := os.ReadFile(resolve.ExpandPath(path))
	if err != nil {
		return "", errors.WithMessagef(err, "unable to read the %s", what)
	}
	return strings.TrimSpace(string(data)), nil
}

// checkCertificateDigest returns an error when the SHA-256 of the PEM
// encoded certificate is not the expected one, as the people of the tier
// that signed it gave it; an empty digest is not compared
func checkCertificateDigest(certPEM, expected string) error {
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

// parseIssuerStatus parses an issuer status of a flag; empty is Unknown,
// which filters nothing
func parseIssuerStatus(val string) (pb.IssuerStatus_Enum, error) {
	if val == "" {
		return pb.IssuerStatus_Unknown, nil
	}
	status := pb.IssuerStatus_Unknown.Parse(val)
	if status == pb.IssuerStatus_Unknown {
		return status, errors.Errorf("invalid status: %s", val)
	}
	return status, nil
}

// parseAuthorityType parses an authority type of a flag; empty is Unknown,
// which filters nothing
func parseAuthorityType(val string) (pb.AuthorityType_Enum, error) {
	if val == "" {
		return pb.AuthorityType_Unknown, nil
	}
	typ := pb.AuthorityType_Unknown.Parse(val)
	if typ == pb.AuthorityType_Unknown {
		return typ, errors.Errorf("invalid type: %s", val)
	}
	return typ, nil
}

// parseCeremonyStatus parses a ceremony status of a flag; empty is Unknown,
// which filters nothing
func parseCeremonyStatus(val string) (pb.CeremonyStatus_Enum, error) {
	if val == "" {
		return pb.CeremonyStatus_Unknown, nil
	}
	status := pb.CeremonyStatus_Unknown.Parse(val)
	if status == pb.CeremonyStatus_Unknown {
		return status, errors.Errorf("invalid status: %s", val)
	}
	return status, nil
}

// parseCeremonyType parses a ceremony type of a flag; empty is Unknown,
// which filters nothing
func parseCeremonyType(val string) (pb.CeremonyType_Enum, error) {
	if val == "" {
		return pb.CeremonyType_Unknown, nil
	}
	typ := pb.CeremonyType_Unknown.Parse(val)
	if typ == pb.CeremonyType_Unknown {
		return typ, errors.Errorf("invalid type: %s", val)
	}
	return typ, nil
}

// parseCertificateStatus parses a certificate status of a flag; empty is
// Unknown, which filters nothing
func parseCertificateStatus(val string) (pb.CertificateStatus_Enum, error) {
	if val == "" {
		return pb.CertificateStatus_Unknown, nil
	}
	status := pb.CertificateStatus_Unknown.Parse(val)
	if status == pb.CertificateStatus_Unknown {
		return status, errors.Errorf("invalid status: %s", val)
	}
	return status, nil
}
