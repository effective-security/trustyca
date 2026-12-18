package admin

import (
	"github.com/effective-security/trustyca/privpb"
)

// MetadataCmd returns the metadata of the server: the public addresses its
// operator configured for the issuers (`ca.issuer_urls`), each with the URL
// templates the settings of an issuer may name and the one the server
// offers first. It is the same for every org.
type MetadataCmd struct {
	Org string `help:"validate an org ID before reading the shared metadata"`
}

// Run the command
func (a *MetadataCmd) Run(app App) error {
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.GetServerMetadata(app.Context(), &privpb.GetServerMetadataRequest{
		OrgID: a.Org,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}
