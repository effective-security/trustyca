package command

import (
	"os"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/clioutput"
	"github.com/effective-security/x/fileutil/resolve"
)

// The commands of this file call the CA of the tenants (pb.CA) on the wfe:
// they need a login or the token of an API key, and act in the org of that
// token.

// CertSignCmd signs a certificate request with a profile of the org
type CertSignCmd struct {
	Profile  string   `required:"" help:"the label of the certificate profile"`
	Csr      string   `name:"csr" required:"" help:"the PEM file with the PKCS#10 certificate request"`
	Project  string   `help:"the ID of the project the certificate belongs to; empty for the org scope"`
	Issuer   string   `help:"the label of the issuer, for a profile that is bound to no issuer"`
	SAN      []string `name:"san" help:"the subject alternative names to add or override"`
	NotAfter string   `help:"the end of the validity in RFC 3339 format; not after the expiry of the profile"`
	Label    string   `help:"a label for search and display"`
	Out      string   `help:"the PEM file to write the certificate to; a file that exists is not replaced"`
}

// Run the command
func (a *CertSignCmd) Run(app App) (err error) {
	request, err := os.ReadFile(resolve.ExpandPath(a.Csr))
	if err != nil {
		return errors.WithMessage(err, "unable to read the certificate request")
	}
	var files *clioutput.Files
	if a.Out != "" {
		files, err = clioutput.Reserve(a.Out)
		if err != nil {
			return err
		}
		defer files.Release(&err)
	}
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	res, err := client.SignCertificate(app.Context(), &pb.SignCertificateRequest{
		ProjectID:     a.Project,
		Profile:       a.Profile,
		IssuerLabel:   a.Issuer,
		RequestFormat: pb.EncodingFormat_PEM,
		Request:       request,
		SAN:           a.SAN,
		NotAfter:      a.NotAfter,
		Label:         a.Label,
	})
	if err != nil {
		return err
	}
	if files != nil {
		cert := res.GetCertificate()
		if cert == nil || cert.Pem == "" {
			return errors.Join(errors.New("the answer has no certificate"), app.Print(res))
		}
		if err = files.Write(cert.Pem); err != nil {
			return errors.Join(errors.Wrapf(err, "certificate %s was issued but could not be saved", cert.ID), app.Print(res))
		}
	}
	return app.Print(res)
}

// CertRevokeCmd revokes a certificate of the org
type CertRevokeCmd struct {
	CertSelector `embed:""`
	Project      string `help:"the ID of the project of the certificate; required for a role granted in the project only"`
	Reason       string `help:"the reason: Unspecified|KeyCompromise|CACompromise|AffiliationChanged|Superseded|CessationOfOperation|CertificateHold|PrivilegeWithdrawn|AACompromise"`
	ReasonText   string `help:"a note on the revocation"`
}

// Run the command
func (a *CertRevokeCmd) Run(app App) error {
	selector, err := a.request()
	if err != nil {
		return err
	}
	if a.Sha256 != "" {
		return errors.New("a revocation names the certificate by ID, --skid or --ikid with --serial")
	}
	reason := pb.ReasonCode_Unspecified
	if a.Reason != "" {
		if reason = pb.ReasonCode_Unspecified.Parse(a.Reason); reason == pb.ReasonCode_Unspecified && a.Reason != pb.ReasonCode_Unspecified.String() {
			return errors.Errorf("invalid reason: %s", a.Reason)
		}
	}
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	res, err := client.RevokeCertificate(app.Context(), &pb.RevokeCertificateRequest{
		ProjectID:    a.Project,
		ID:           selector.ID,
		SKID:         selector.SKID,
		IssuerSerial: selector.IssuerSerial,
		Reason:       reason,
		ReasonText:   a.ReasonText,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// CrlImportCmd stores the CRL of an upstream CA of the org: a CA above one
// of its issuers whose key is in another tier, which signs the CRL. The
// service then serves it at the CRL address of the certificates that CA
// signed. The file is the CRL as that tier wrote it, in PEM, or in DER as
// a CRL distribution point serves it.
type CrlImportCmd struct {
	File string `arg:"" help:"the file of the CRL, in PEM or DER"`
}

// Run the command
func (a *CrlImportCmd) Run(app App) error {
	crl, err := clioutput.ReadCRL(a.File)
	if err != nil {
		return err
	}
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	res, err := client.ImportCrl(app.Context(), &pb.ImportCrlRequest{
		Crl: crl,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}
