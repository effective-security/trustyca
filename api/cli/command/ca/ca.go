package ca

import (
	"github.com/effective-security/trustyca/api/cli/command"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/cliflags"
)

// Cmd is the base command of the CA of the org of the login
type Cmd struct {
	Issuer    IssuerCmd       `cmd:"" help:"issuer commands"`
	Ceremony  CeremonyCmd     `cmd:"" help:"ceremony commands: the approvals of an operation on an authority"`
	Policy    PolicyCmd       `cmd:"" help:"approval policy commands: how many people an operation on an authority requires"`
	Providers KeyProvidersCmd `cmd:"" help:"list the key providers the selected org can keep the keys of its issuers in"`
	Provider  KeyProviderCmd  `cmd:"" help:"key provider commands: the cloud accounts the org brings for the keys of its issuers"`
	Metadata  MetadataCmd     `cmd:"" help:"print the server metadata: the URL templates the server offers and accepts for the AIA, OCSP and CRL addresses of an issuer"`
	Profile   ProfileCmd      `cmd:"" help:"certificate profile commands"`
	Root      RootCmd         `cmd:"" help:"trust anchor commands"`
	Cert      CertCmd         `cmd:"" help:"certificate commands"`
	Crl       CrlCmd          `cmd:"" help:"CRL commands"`
	Summary   SummaryCmd      `cmd:"" help:"the counts of the issuers, certificates and CRLs of the selected org"`
}

// Scope names the project of a request: the org is the one of the token
type Scope struct {
	Project string `help:"the ID of the project; empty for the org scope. A role granted in the project only must name it"`
}

// CeremonyFlags make the command of an operation ask for its approvals
// instead of running it
type CeremonyFlags struct {
	Ceremony    bool   `help:"create a ceremony that asks for the approvals of the operation instead of running it; 'ca ceremony execute' runs it once it is approved"`
	Description string `help:"with --ceremony: why the operation is asked for, for the people who approve it"`
}

// create asks for the approvals of the operation of the request and prints
// the ceremony, with the digest its approvers compare
func (f *CeremonyFlags) create(app command.App, req *pb.CreateCeremonyRequest) error {
	req.Description = f.Description
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	res, err := client.CreateCeremony(app.Context(), req)
	if err != nil {
		return err
	}
	return app.Print(res)
}

// KeyProvidersCmd lists the key providers the org can keep the keys of its
// issuers in, in the order of preference
type KeyProvidersCmd struct {
	Scope `embed:""`
	Type  string `help:"limit to the providers of the authority type: Root|Intermediate|Issuing|Shaken|ShakenDelegated"`
}

// Run the command
func (a *KeyProvidersCmd) Run(app command.App) error {
	typ, err := cliflags.ParseAuthorityType(a.Type)
	if err != nil {
		return err
	}
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	res, err := client.GetKeyProviders(app.Context(), &pb.GetKeyProvidersRequest{
		ProjectID: a.Project,
		Type:      typ,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// MetadataCmd returns the metadata of the server: the public addresses its
// operator configured for the issuers, each with the URL templates the
// settings of an issuer may name (--aia-url, --ocsp-url, --crl-url) and the
// one the server offers first
type MetadataCmd struct{}

// Run the command
func (a *MetadataCmd) Run(app command.App) error {
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	res, err := client.GetServerMetadata(app.Context(), &pb.GetServerMetadataRequest{})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// SummaryCmd returns the counts of the dashboard of the org, or of one of
// its projects: the issuers by status, the certificates by status and by
// expiry, and the issuers that publish CRLs by the state of their CRL
type SummaryCmd struct {
	Scope `embed:""`
}

// Run the command
func (a *SummaryCmd) Run(app command.App) error {
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	res, err := client.GetSummary(app.Context(), &pb.GetSummaryRequest{
		ProjectID: a.Project,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// RootCmd is the base command of the trust anchors of the org; `trustyca
// root list` lists them
type RootCmd struct {
	Register RootRegisterCmd `cmd:"" help:"register a self-signed CA certificate as a trust anchor of the selected org"`
}

// RootRegisterCmd registers an external trust anchor of the org: the root
// of an authority whose key is in another tier
type RootRegisterCmd struct {
	Certificate string `required:"" help:"the PEM file of the self-signed CA certificate"`
	Trust       string `help:"the trust scope: Public|Private; empty for any"`
}

// Run the command
func (a *RootRegisterCmd) Run(app command.App) error {
	trust, err := cliflags.ParseTrust(a.Trust)
	if err != nil {
		return err
	}
	pem, err := cliflags.ReadPEM(a.Certificate, "certificate")
	if err != nil {
		return err
	}
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	res, err := client.RegisterRoot(app.Context(), &pb.RegisterRootRequest{
		Pem:   pem,
		Trust: trust,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}
