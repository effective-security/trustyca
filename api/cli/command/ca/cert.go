package ca

import (
	"os"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/cli/command"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/cliflags"
	"github.com/effective-security/trustyca/internal/clioutput"
	"github.com/effective-security/x/fileutil/resolve"
)

// CertCmd is the base command of the certificates of the org; `trustyca
// cert get` and `cert status` read one by its identifiers
type CertCmd struct {
	List   CertListCmd   `cmd:"" help:"list the certificates of the selected org"`
	Sign   CertSignCmd   `cmd:"" help:"sign a certificate request with a profile of the selected org"`
	Revoke CertRevokeCmd `cmd:"" help:"revoke a certificate of the selected org"`
}

// CertListCmd lists the certificates of the org, or of one of its projects
type CertListCmd struct {
	Scope              `embed:""`
	IKID               string `name:"ikid" help:"the key identifier of the issuer to filter by"`
	Profile            string `help:"the profile label to filter by"`
	Status             string `help:"the status to filter by: Active|Expired|Revoked"`
	ExpiringBefore     string `help:"the certificates whose validity ends before the RFC3339 time"`
	cliflags.PageFlags `embed:""`
}

// Run the command
func (a *CertListCmd) Run(app command.App) error {
	status, err := cliflags.ParseCertificateStatus(a.Status)
	if err != nil {
		return err
	}
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	res, err := client.ListCertificates(app.Context(), &pb.ListCertificatesRequest{
		ProjectID:      a.Project,
		IKID:           a.IKID,
		Profile:        a.Profile,
		Status:         status,
		ExpiringBefore: a.ExpiringBefore,
		Limit:          a.Limit,
		Cursor:         a.Cursor,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// CertSignCmd signs a certificate request with a profile of the org
type CertSignCmd struct {
	Scope    `embed:""`
	Profile  string   `required:"" help:"the label of the certificate profile"`
	Csr      string   `name:"csr" required:"" help:"the PEM file with the PKCS#10 certificate request"`
	Issuer   string   `help:"the label of the issuer, for a profile that is bound to no issuer"`
	SAN      []string `name:"san" help:"the subject alternative names to add or override"`
	NotAfter string   `help:"the end of the validity in RFC 3339 format; not after the expiry of the profile"`
	Label    string   `help:"a label for search and display"`
	Out      string   `help:"the PEM file to write the certificate to; a file that exists is not replaced"`
}

// Run the command
func (a *CertSignCmd) Run(app command.App) (err error) {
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

// CertRevokeCmd revokes a certificate of the org, named by its ID, its
// subject key identifier, or its issuer and serial number
type CertRevokeCmd struct {
	Scope      `embed:""`
	ID         string `arg:"" optional:"" help:"the ID of the certificate"`
	SKID       string `name:"skid" help:"the subject key identifier: the newest certificate of the key"`
	IKID       string `name:"ikid" help:"the key identifier of the issuer, with --serial"`
	Serial     string `help:"the serial number of the certificate, with --ikid"`
	Reason     string `help:"the reason: Unspecified|KeyCompromise|CACompromise|AffiliationChanged|Superseded|CessationOfOperation|CertificateHold|PrivilegeWithdrawn|AACompromise"`
	ReasonText string `help:"a note on the revocation"`
}

// Run the command
func (a *CertRevokeCmd) Run(app command.App) error {
	if (a.IKID == "") != (a.Serial == "") {
		return errors.New("--ikid and --serial are used together")
	}
	if a.ID == "" && a.SKID == "" && a.IKID == "" {
		return errors.New("certificate ID, --skid or --ikid with --serial is required")
	}
	reason, err := cliflags.ParseReason(a.Reason)
	if err != nil {
		return err
	}
	req := &pb.RevokeCertificateRequest{
		ProjectID:  a.Project,
		ID:         a.ID,
		SKID:       a.SKID,
		Reason:     reason,
		ReasonText: a.ReasonText,
	}
	if a.IKID != "" {
		req.IssuerSerial = &pb.IssuerSerial{
			IKID:         a.IKID,
			SerialNumber: a.Serial,
		}
	}
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	res, err := client.RevokeCertificate(app.Context(), req)
	if err != nil {
		return err
	}
	return app.Print(res)
}
