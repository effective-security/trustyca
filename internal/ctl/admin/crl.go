package admin

import (
	"github.com/effective-security/trustyca/internal/clioutput"
	"github.com/effective-security/trustyca/privpb"
)

// CrlCmd is the base command of the CRLs
type CrlCmd struct {
	Get     CrlGetCmd     `cmd:"" help:"get the current CRL of an issuer"`
	Publish CrlPublishCmd `cmd:"" help:"publish the CRL of an issuer, or the due CRLs of the issuers in scope"`
	Import  CrlImportCmd  `cmd:"" help:"import the CRL of an upstream CA of an org, signed by the tier that has its key"`
}

// CrlGetCmd returns the current CRL of an issuer, and writes it to a file
// for another tier to import
type CrlGetCmd struct {
	Org  string `help:"the ID of the org; empty finds the CRL of any org"`
	IKID string `name:"ikid" required:"" help:"the key identifier of the issuer"`
	Out  string `help:"the PEM file to write the CRL to, for the tiers under the issuer to import; a file that exists is not replaced"`
}

// Run the command
func (a *CrlGetCmd) Run(app App) (err error) {
	var files *clioutput.Files
	if a.Out != "" {
		files, err = clioutput.Reserve(a.Out)
		if err != nil {
			return err
		}
		defer files.Release(&err)
	}
	client, err := app.BackendClient()
	if err != nil {
		return err
	}
	res, err := client.GetCRL(app.Context(), &privpb.GetCrlRequest{
		OrgID: a.Org,
		IKID:  a.IKID,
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
// CRLs of the issuers of the org, of its project, or of every org when no
// org is named
type CrlPublishCmd struct {
	Org     string `help:"the ID of the org; empty publishes for every org"`
	Project string `help:"the ID of the project, with --org"`
	IKID    string `name:"ikid" help:"the key identifier of the issuer; empty publishes the due CRLs of every issuer in scope"`
	Force   bool   `help:"publish although the current CRL is not due for renewal"`
}

// Run the command
func (a *CrlPublishCmd) Run(app App) error {
	client, err := app.BackendClient()
	if err != nil {
		return err
	}
	res, err := client.PublishCrls(app.Context(), &privpb.PublishCrlsRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
		IKID:      a.IKID,
		Force:     a.Force,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// CrlImportCmd stores the CRL of an upstream CA of an org: a CA above one
// of its issuers whose key is in another tier, which signs the CRL. The
// deployment then serves it at the CRL address of the certificates that CA
// signed. The file is the CRL as that tier wrote it (ca crl get --out), in
// PEM, or in DER as a CRL distribution point serves it.
type CrlImportCmd struct {
	Org  string `required:"" help:"the ID of the org"`
	File string `arg:"" help:"the file of the CRL, in PEM or DER"`
}

// Run the command
func (a *CrlImportCmd) Run(app App) error {
	crl, err := clioutput.ReadCRL(a.File)
	if err != nil {
		return err
	}
	client, err := app.BackendClient()
	if err != nil {
		return err
	}
	res, err := client.ImportCrl(app.Context(), &privpb.ImportCrlRequest{
		OrgID: a.Org,
		Crl:   crl,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}
