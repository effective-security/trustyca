package admin

import (
	"github.com/effective-security/trustyca/internal/cliflags"
	"github.com/effective-security/trustyca/privpb"
)

// KeyProviderCmd is the base command of the key providers of an org: its
// own accounts of a cloud key management service. Only an Owner of the org
// manages them. The operator names the org.
type KeyProviderCmd struct {
	Register KeyProviderRegisterCmd `cmd:"" help:"register a key provider: an AWS KMS or a Google Cloud KMS account of the org"`
	Verify   KeyProviderVerifyCmd   `cmd:"" help:"check the credentials of a key provider against its account and make it active"`
	Update   KeyProviderUpdateCmd   `cmd:"" help:"replace the credentials of a key provider"`
	Delete   KeyProviderDeleteCmd   `cmd:"" help:"remove a key provider that no issuer has its key in"`
	List     KeyProviderListCmd     `cmd:"" help:"list the key providers of the org"`
}

// KeyProviderRegisterCmd registers a key provider of the org. The answer has
// the external ID and the trust policy of an AWS role: register the provider
// without credentials, make the role, then give its ARN to `update`.
type KeyProviderRegisterCmd struct {
	Org                      string `required:"" help:"the ID of the org"`
	cliflags.AccountFlags    `embed:""`
	cliflags.CredentialFlags `embed:""`
}

// Run the command
func (a *KeyProviderRegisterCmd) Run(app App) error {
	cloud, err := cliflags.ParseCloud(a.Cloud)
	if err != nil {
		return err
	}
	types, err := cliflags.ParseAuthorityTypes(a.Types)
	if err != nil {
		return err
	}
	credentials, err := a.Request()
	if err != nil {
		return err
	}
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.RegisterKeyProvider(app.Context(), &privpb.RegisterKeyProviderRequest{
		OrgID:          a.Org,
		Name:           a.Name,
		Description:    a.Description,
		Cloud:          cloud,
		Region:         a.Region,
		KeyRing:        a.KeyRing,
		AuthorityTypes: types,
		Credentials:    credentials,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// KeyProviderVerifyCmd checks a key provider of the org against its account
type KeyProviderVerifyCmd struct {
	Org string `required:"" help:"the ID of the org"`
	ID  string `arg:"" help:"the ID of the key provider"`
}

// Run the command
func (a *KeyProviderVerifyCmd) Run(app App) error {
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.VerifyKeyProvider(app.Context(), &privpb.VerifyKeyProviderRequest{
		OrgID: a.Org,
		ID:    a.ID,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// KeyProviderUpdateCmd replaces the credentials of a key provider of the org
type KeyProviderUpdateCmd struct {
	Org                      string `required:"" help:"the ID of the org"`
	ID                       string `arg:"" help:"the ID of the key provider"`
	cliflags.CredentialFlags `embed:""`
}

// Run the command
func (a *KeyProviderUpdateCmd) Run(app App) error {
	credentials, err := a.RequiredRequest()
	if err != nil {
		return err
	}
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.UpdateKeyProvider(app.Context(), &privpb.UpdateKeyProviderRequest{
		OrgID:       a.Org,
		ID:          a.ID,
		Credentials: credentials,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// KeyProviderDeleteCmd removes a key provider of the org
type KeyProviderDeleteCmd struct {
	Org string `required:"" help:"the ID of the org"`
	ID  string `arg:"" help:"the ID of the key provider"`
}

// Run the command
func (a *KeyProviderDeleteCmd) Run(app App) error {
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	_, err = client.DeleteKeyProvider(app.Context(), &privpb.DeleteKeyProviderRequest{
		OrgID: a.Org,
		ID:    a.ID,
	})
	return err
}

// KeyProviderListCmd lists the key providers of the org, the pending ones too
type KeyProviderListCmd struct {
	Org string `required:"" help:"the ID of the org"`
}

// Run the command
func (a *KeyProviderListCmd) Run(app App) error {
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.GetOrgKeyProviders(app.Context(), &privpb.GetOrgKeyProvidersRequest{
		OrgID: a.Org,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}
