package admin

import (
	"github.com/effective-security/trustyca/privpb"
)

// KeyProvidersCmd returns the key providers an org can keep the keys of
// its issuers in, in the order of preference of the server: the first one
// that takes an authority type is the provider of an issuer that names none
type KeyProvidersCmd struct {
	OrgScope `embed:""`
	Type     string `help:"limit to the providers of the authority type: Root|Intermediate|Issuing|Shaken|ShakenDelegated"`
}

// Run the command
func (a *KeyProvidersCmd) Run(app App) error {
	typ, err := parseAuthorityType(a.Type)
	if err != nil {
		return err
	}
	client, err := app.BackendClient()
	if err != nil {
		return err
	}
	res, err := client.GetKeyProviders(app.Context(), &privpb.GetKeyProvidersRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
		Type:      typ,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}
