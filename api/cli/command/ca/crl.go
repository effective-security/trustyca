package ca

import (
	"github.com/effective-security/trustyca/api/cli/command"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/clioutput"
)

// CrlCmd is the base command of the CRLs of the org
type CrlCmd struct {
	Get     CrlGetCmd     `cmd:"" help:"get the current CRL of an issuer of the selected org, and write it for another tier"`
	Publish CrlPublishCmd `cmd:"" help:"publish the CRL of an issuer, or the due CRLs of the issuers in scope"`
	Import  CrlImportCmd  `cmd:"" help:"import the CRL of an upstream CA of the selected org, signed by the tier that has its key"`
}

// CrlGetCmd returns the current CRL of an issuer of the org, and writes it
// to a file for the tiers under the issuer to import
type CrlGetCmd struct {
	IKID string `name:"ikid" required:"" help:"the key identifier of the issuer"`
	Out  string `help:"the PEM file to write the CRL to, for the tiers under the issuer to import; a file that exists is not replaced"`
}

// Run the command
func (a *CrlGetCmd) Run(app command.App) (err error) {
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
	res, err := client.GetCRL(app.Context(), &pb.GetCrlRequest{
		IKID: a.IKID,
	})
	if err != nil {
		return err
	}
	if files != nil {
		err = files.Write(res.GetCrl().GetPem())
		if err != nil {
			return err
		}
	}
	return app.Print(res)
}

// CrlPublishCmd publishes CRLs on demand: the CRL of one issuer, or the due
// CRLs of the issuers of the org, or of its project
type CrlPublishCmd struct {
	Scope `embed:""`
	IKID  string `name:"ikid" help:"the key identifier of the issuer; empty publishes the due CRLs of every issuer in scope"`
	Force bool   `help:"publish although the current CRL is not due for renewal"`
}

// Run the command
func (a *CrlPublishCmd) Run(app command.App) error {
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	res, err := client.PublishCrls(app.Context(), &pb.PublishCrlsRequest{
		ProjectID: a.Project,
		IKID:      a.IKID,
		Force:     a.Force,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// CrlImportCmd stores the CRL of an upstream CA of the org: a CA above one
// of its issuers whose key is in another tier, which signs the CRL. The
// service then serves it at the CRL address of the certificates that CA
// signed. The file is the CRL as that tier wrote it (`ca crl get --out`),
// in PEM, or in DER as a CRL distribution point serves it.
type CrlImportCmd struct {
	File string `arg:"" help:"the file of the CRL, in PEM or DER"`
}

// Run the command
func (a *CrlImportCmd) Run(app command.App) error {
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
