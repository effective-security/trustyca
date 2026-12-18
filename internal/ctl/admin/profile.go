package admin

import (
	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/internal/cliflags"
	"github.com/effective-security/trustyca/privpb"
)

// ProfileCmd is the base command of the certificate profiles
type ProfileCmd struct {
	List      ProfileListCmd      `cmd:"" help:"list profiles across orgs"`
	Get       ProfileGetCmd       `cmd:"" help:"get a profile of an org by ID or label"`
	Templates ProfileTemplatesCmd `cmd:"" help:"list the templates of the profile catalog of the server"`
	Register  ProfileRegisterCmd  `cmd:"" help:"create or replace a profile of an org from a YAML file, or from a template of the catalog"`
	Delete    ProfileDeleteCmd    `cmd:"" help:"delete a profile of an org"`
}

// ProfileTemplatesCmd returns the profile catalog of the server: the
// templates an org copies its profiles from with `profile register
// --template`
type ProfileTemplatesCmd struct {
	Org string `help:"validate an org ID before reading the shared catalog"`
}

// Run the command
func (a *ProfileTemplatesCmd) Run(app App) error {
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.GetProfileTemplates(app.Context(), &privpb.GetProfileTemplatesRequest{
		OrgID: a.Org,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// ProfileListCmd lists profiles across orgs or within a selected scope
type ProfileListCmd struct {
	OrgFilter          `embed:""`
	Issuer             string   `help:"the issuer label to filter by"`
	IDs                []string `name:"id" help:"the IDs of the profiles to return"`
	Labels             []string `name:"label" help:"the labels of the profiles to return"`
	cliflags.PageFlags `embed:""`
}

// Run the command
func (a *ProfileListCmd) Run(app App) error {
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.ListProfiles(app.Context(), &privpb.ListProfilesRequest{
		OrgID:       a.Org,
		ProjectID:   a.Project,
		IssuerLabel: a.Issuer,
		IDs:         a.IDs,
		Labels:      a.Labels,
		Limit:       a.Limit,
		Cursor:      a.Cursor,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// ProfileGetCmd returns a profile of an org
type ProfileGetCmd struct {
	OrgScope `embed:""`
	ID       string `arg:"" optional:"" help:"the ID of the profile"`
	Label    string `help:"the label of the profile, resolved in the project then in the org"`
}

// Run the command
func (a *ProfileGetCmd) Run(app App) error {
	if a.ID == "" && a.Label == "" {
		return errors.New("profile ID or label is required")
	}
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.GetProfile(app.Context(), &privpb.GetProfileRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
		ID:        a.ID,
		Label:     a.Label,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// ProfileRegisterCmd creates or replaces a profile of an org, keyed by its
// label in the scope: from a file in the YAML shape of the profiles of a
// ca-config file, or as a copy of a template of the profile catalog of the
// server, with the label, the issuer, the description and the expiry the
// flags give
type ProfileRegisterCmd struct {
	OrgScope               `embed:""`
	cliflags.ProfileSource `embed:""`
}

// Run the command
func (a *ProfileRegisterCmd) Run(app App) error {
	template, profile, err := a.Profile()
	if err != nil {
		return err
	}
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.RegisterProfile(app.Context(), &privpb.RegisterProfileRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
		Template:  template,
		Profile:   profile,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// ProfileDeleteCmd deletes a profile of an org
type ProfileDeleteCmd struct {
	Org     string `required:"" help:"the ID of the org"`
	Project string `help:"the ID of the project the profile belongs to; empty for any"`
	ID      string `arg:"" help:"the ID of the profile"`
}

// Run the command
func (a *ProfileDeleteCmd) Run(app App) error {
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	_, err = client.DeleteProfile(app.Context(), &privpb.DeleteProfileRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
		ID:        a.ID,
	})
	if err != nil {
		return err
	}
	return nil
}
