package admin

import (
	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/cliflags"
	"github.com/effective-security/trustyca/internal/clioutput"
	"github.com/effective-security/trustyca/privpb"
)

// CeremonyCmd is the base command of the ceremonies: an operation on an
// authority that waits for the approvals the policy of its scope requires.
// A ceremony is created by the command of its operation with --ceremony
// (`ca issuer register|import|sign|activate|destroy`, `ca policy set`),
// approved by the people who compared its digest, and run by `execute`.
type CeremonyCmd struct {
	List    CeremonyListCmd    `cmd:"" help:"list ceremonies across orgs, newest first"`
	Get     CeremonyGetCmd     `cmd:"" help:"get a ceremony with its frozen request, its preview and its approvals"`
	Approve CeremonyApproveCmd `cmd:"" help:"approve the request of a ceremony, by the digest you compared"`
	Reject  CeremonyRejectCmd  `cmd:"" help:"reject a pending ceremony: it ends, whatever approvals it had"`
	Cancel  CeremonyCancelCmd  `cmd:"" help:"withdraw a ceremony that still waits"`
	Execute CeremonyExecuteCmd `cmd:"" help:"run the request of an approved ceremony"`
}

// CeremonyFlags make the command of an operation ask for its approvals
// instead of running it
type CeremonyFlags struct {
	Ceremony    bool   `help:"create a ceremony that asks for the approvals of the operation instead of running it; 'ca ceremony execute' runs it once it is approved"`
	Description string `help:"with --ceremony: why the operation is asked for, for the people who approve it"`
}

// create asks for the approvals of the operation of the request and prints
// the ceremony, with the digest its approvers compare
func (f *CeremonyFlags) create(app App, req *privpb.CreateCeremonyRequest) error {
	req.Description = f.Description
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.CreateCeremony(app.Context(), req)
	if err != nil {
		return err
	}
	return app.Print(res)
}

// CeremonyListCmd lists ceremonies across orgs or within a selected scope
type CeremonyListCmd struct {
	OrgFilter          `embed:""`
	Status             string `help:"the status to filter by: Pending|Approved|Rejected|Canceled|Expired|Executed|Failed"`
	Type               string `help:"the type to filter by: IssuerKey|IssuerCertificate|IssuerActivation|IssuerImport|IssuerDestruction|PolicyChange"`
	cliflags.PageFlags `embed:""`
}

// Run the command
func (a *CeremonyListCmd) Run(app App) error {
	status, err := cliflags.ParseCeremonyStatus(a.Status)
	if err != nil {
		return err
	}
	typ, err := cliflags.ParseCeremonyType(a.Type)
	if err != nil {
		return err
	}
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.ListCeremonies(app.Context(), &privpb.ListCeremoniesRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
		Status:    status,
		Type:      typ,
		Limit:     a.Limit,
		Cursor:    a.Cursor,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// CeremonyRef names a ceremony of an org
type CeremonyRef struct {
	Org     string `required:"" help:"the ID of the org"`
	Project string `help:"the ID of the project the ceremony belongs to; empty for any"`
	ID      string `arg:"" help:"the ID of the ceremony"`
}

// CeremonyGetCmd returns the record of a ceremony: what an approver reads
// before approving its digest
type CeremonyGetCmd struct {
	CeremonyRef `embed:""`
}

// Run the command
func (a *CeremonyGetCmd) Run(app App) error {
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.GetCeremony(app.Context(), &privpb.GetCeremonyRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
		ID:        a.ID,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// CeremonyApproveCmd records the approval of the caller for the request of
// a ceremony. The digest is the one the caller read in the record of the
// ceremony and compared with the people who asked: the service refuses
// another one.
type CeremonyApproveCmd struct {
	CeremonyRef `embed:""`
	Digest      string `required:"" help:"the digest of the request you approve, as 'ca ceremony get' shows it"`
	Comment     string `help:"a note for the record"`
}

// Run the command
func (a *CeremonyApproveCmd) Run(app App) error {
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.ApproveCeremony(app.Context(), &privpb.ApproveCeremonyRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
		ID:        a.ID,
		Digest:    a.Digest,
		Comment:   a.Comment,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// CeremonyRejectCmd records the refusal of the caller, which ends a pending
// ceremony
type CeremonyRejectCmd struct {
	CeremonyRef `embed:""`
	Comment     string `help:"why, for the record"`
}

// Run the command
func (a *CeremonyRejectCmd) Run(app App) error {
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.RejectCeremony(app.Context(), &privpb.RejectCeremonyRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
		ID:        a.ID,
		Comment:   a.Comment,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// CeremonyCancelCmd withdraws a ceremony that still waits
type CeremonyCancelCmd struct {
	CeremonyRef `embed:""`
}

// Run the command
func (a *CeremonyCancelCmd) Run(app App) error {
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.CancelCeremony(app.Context(), &privpb.CancelCeremonyRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
		ID:        a.ID,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// CeremonyExecuteCmd runs the frozen request of an approved ceremony and
// prints what it made. The execution of a signing step writes the files the
// other tier activates its issuer with, as `ca issuer sign` does: they are
// named here, and a ceremony that signs no certificate takes none.
type CeremonyExecuteCmd struct {
	CeremonyRef          `embed:""`
	cliflags.SignedFiles `embed:""`
}

// Run the command
func (a *CeremonyExecuteCmd) Run(app App) (err error) {
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	var files *clioutput.Files
	if a.Named() {
		// nothing is signed for files that cannot be written, or that the
		// ceremony does not make
		files, err = a.Reserve()
		if err != nil {
			return err
		}
		defer files.Release(&err)
		c, err := client.GetCeremony(app.Context(), &privpb.GetCeremonyRequest{
			OrgID:     a.Org,
			ProjectID: a.Project,
			ID:        a.ID,
		})
		if err != nil {
			return err
		}
		if c.Type != pb.CeremonyType_IssuerCertificate {
			return errors.Errorf("ceremony %s signs no certificate of a subordinate CA: it writes no file", c.ID)
		}
	}
	res, err := client.ExecuteCeremony(app.Context(), &privpb.ExecuteCeremonyRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
		ID:        a.ID,
	})
	if err != nil {
		return err
	}
	if files != nil {
		if err = cliflags.WriteSigned(files, res.IssuerCertificate); err != nil {
			return errors.Join(err, app.Print(res))
		}
	}
	return app.Print(res)
}

// PolicyCmd is the base command of the approval policy of an org
type PolicyCmd struct {
	Get PolicyGetCmd `cmd:"" help:"get the approval policy that applies to an org, or to a project"`
	Set PolicySetCmd `cmd:"" help:"set the number of approvals an operation on an authority requires"`
}

// PolicyGetCmd returns the approval policy that applies to a scope: the one
// of the project, else the one of the org, else the default of one approval
type PolicyGetCmd struct {
	OrgScope `embed:""`
}

// Run the command
func (a *PolicyGetCmd) Run(app App) error {
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.GetPolicy(app.Context(), &privpb.GetPolicyRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// PolicySetCmd sets the approval policy of an org, or of a project. Where
// the policy in force asks for two or more approvals, the change is itself
// a ceremony: --ceremony.
type PolicySetCmd struct {
	OrgScope      `embed:""`
	Approvals     uint32 `required:"" help:"the number of people who approve an operation on an authority, the one who asks included; 1 lets one person act"`
	TTL           string `name:"ttl" help:"how long a ceremony waits for its approvals and its execution, e.g. 168h; empty keeps the time of the policy in force"`
	CeremonyFlags `embed:""`
}

// Run the command
func (a *PolicySetCmd) Run(app App) error {
	if a.Approvals == 0 {
		return errors.New("approvals is required: at least 1")
	}
	req := &privpb.SetPolicyRequest{
		OrgID:       a.Org,
		ProjectID:   a.Project,
		Approvals:   a.Approvals,
		CeremonyTTL: a.TTL,
	}
	if a.Ceremony {
		return a.create(app, &privpb.CreateCeremonyRequest{
			OrgID:        a.Org,
			ProjectID:    a.Project,
			PolicyChange: req,
		})
	}
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.SetPolicy(app.Context(), req)
	if err != nil {
		return err
	}
	return app.Print(res)
}
