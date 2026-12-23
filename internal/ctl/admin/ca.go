package admin

import (
	"github.com/cockroachdb/errors"
)

// CACmd manages authorities through Admin. Operators name the target org
// explicitly for org operations. Lists default to every org.
type CACmd struct {
	Issuer    IssuerCmd       `cmd:"" help:"issuer commands"`
	Ceremony  CeremonyCmd     `cmd:"" help:"ceremony commands: the approvals of an operation on an authority"`
	Policy    PolicyCmd       `cmd:"" help:"approval policy commands: how many people an operation on an authority requires"`
	Providers KeyProvidersCmd `cmd:"" help:"list the available key providers, optionally filtered by org"`
	Provider  KeyProviderCmd  `cmd:"" help:"key provider commands: the cloud accounts an org brings for the keys of its issuers"`
	Metadata  MetadataCmd     `cmd:"" help:"print the server metadata: the URL templates the server offers and accepts for the AIA, OCSP and CRL addresses of an issuer"`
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
