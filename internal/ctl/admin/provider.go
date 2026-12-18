package admin

import (
	"github.com/effective-security/trustyca/internal/cliflags"
	"github.com/effective-security/trustyca/privpb"
)

// KeyProvidersCmd lists usable providers in preference order, optionally
// limited to those that accept an org or authority type.
type KeyProvidersCmd struct {
	OrgFilter `embed:""`
	Type      string `help:"limit to the providers of the authority type: Root|Intermediate|Issuing|Shaken|ShakenDelegated"`
}

// Run the command
func (a *KeyProvidersCmd) Run(app App) error {
	typ, err := cliflags.ParseAuthorityType(a.Type)
	if err != nil {
		return err
	}
	client, err := app.AdminClient()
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
