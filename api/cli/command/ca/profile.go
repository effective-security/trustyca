package ca

import (
	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/cli/command"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/cliflags"
)

// ProfileCmd is the base command of the certificate profiles of the org
type ProfileCmd struct {
	List      ProfileListCmd      `cmd:"" help:"list the profiles of the selected org"`
	Get       ProfileGetCmd       `cmd:"" help:"get a profile of the selected org by ID or label"`
	Templates ProfileTemplatesCmd `cmd:"" help:"list the templates of the profile catalog of the server"`
	Register  ProfileRegisterCmd  `cmd:"" help:"create or replace a profile of the selected org from a YAML file, or from a template of the catalog"`
	Delete    ProfileDeleteCmd    `cmd:"" help:"delete a profile of the selected org"`
}

// ProfileTemplatesCmd returns the profile catalog of the server: the
// templates the operator installed, which an org copies its profiles from
// with `ca profile register --template`
type ProfileTemplatesCmd struct{}

// Run the command
func (a *ProfileTemplatesCmd) Run(app command.App) error {
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	res, err := client.GetProfileTemplates(app.Context(), &pb.GetProfileTemplatesRequest{})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// ProfileListCmd lists the profiles of the org, or of one of its projects
type ProfileListCmd struct {
	Scope              `embed:""`
	Issuer             string   `help:"the issuer label to filter by"`
	IDs                []string `name:"id" help:"the IDs of the profiles to return"`
	Labels             []string `name:"label" help:"the labels of the profiles to return"`
	cliflags.PageFlags `embed:""`
}

// Run the command
func (a *ProfileListCmd) Run(app command.App) error {
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	res, err := client.ListProfiles(app.Context(), &pb.ListProfilesRequest{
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

// ProfileGetCmd returns a profile of the org
type ProfileGetCmd struct {
	Scope `embed:""`
	ID    string `arg:"" optional:"" help:"the ID of the profile"`
	Label string `help:"the label of the profile, resolved in the project then in the org"`
}

// Run the command
func (a *ProfileGetCmd) Run(app command.App) error {
	if a.ID == "" && a.Label == "" {
		return errors.New("profile ID or label is required")
	}
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	res, err := client.GetProfile(app.Context(), &pb.GetProfileRequest{
		ProjectID: a.Project,
		ID:        a.ID,
		Label:     a.Label,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// ProfileRegisterCmd creates or replaces a profile of the org, keyed by
// its label in the scope: from a file in the YAML shape of the profiles of
// a ca-config file, or as a copy of a template of the profile catalog of
// the server, with the label, the issuer, the description and the expiry
// the flags give
type ProfileRegisterCmd struct {
	Scope                  `embed:""`
	cliflags.ProfileSource `embed:""`
}

// Run the command
func (a *ProfileRegisterCmd) Run(app command.App) error {
	template, profile, err := a.Profile()
	if err != nil {
		return err
	}
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	res, err := client.RegisterProfile(app.Context(), &pb.RegisterProfileRequest{
		ProjectID: a.Project,
		Template:  template,
		Profile:   profile,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// ProfileDeleteCmd deletes a profile of the org
type ProfileDeleteCmd struct {
	Scope `embed:""`
	ID    string `arg:"" help:"the ID of the profile"`
}

// Run the command
func (a *ProfileDeleteCmd) Run(app command.App) error {
	client, err := app.CAClient()
	if err != nil {
		return err
	}
	_, err = client.DeleteProfile(app.Context(), &pb.DeleteProfileRequest{
		ProjectID: a.Project,
		ID:        a.ID,
	})
	return err
}
