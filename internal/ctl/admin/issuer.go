package admin

import (
	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/clioutput"
	"github.com/effective-security/trustyca/privpb"
)

// IssuerCmd is the base command of the issuers
type IssuerCmd struct {
	List     IssuerListCmd     `cmd:"" help:"list the issuers of every org, or of an org"`
	Get      IssuerGetCmd      `cmd:"" help:"get an issuer of an org by ID, label or key identifier"`
	Register IssuerRegisterCmd `cmd:"" help:"create an issuer: a self-signed root, one signed by a parent, or a pending one with a CSR"`
	Import   IssuerImportCmd   `cmd:"" help:"import an issuer from its certificate and key"`
	Request  IssuerRequestCmd  `cmd:"" help:"write the certificate request of a pending issuer to a file, for the tier that signs it"`
	Sign     IssuerSignCmd     `cmd:"" help:"sign the certificate request of a subordinate CA of another tier with a CA profile of an issuer"`
	Activate IssuerActivateCmd `cmd:"" help:"activate a pending issuer with the certificate another tier signed for it"`
	Delete   IssuerDeleteCmd   `cmd:"" help:"remove a pending issuer and destroy its key, or remove an upstream CA no issuer of the org is under"`
	Archive  IssuerArchiveCmd  `cmd:"" help:"archive an active issuer: it signs nothing new but still serves CRL and OCSP"`
	Destroy  IssuerDestroyCmd  `cmd:"" help:"destroy the key of an archived issuer"`
}

// IssuerListCmd lists issuers across orgs, the support view of
// privpb.Admin
type IssuerListCmd struct {
	Org       string   `help:"the ID of the org; empty lists every org"`
	Project   string   `help:"the ID of the project, with --org"`
	Label     string   `help:"the label to filter by"`
	Status    string   `help:"the status to filter by: Pending|Active|Archived|Destroyed|External"`
	Type      string   `help:"the type to filter by: Root|Intermediate|Issuing|Shaken|ShakenDelegated"`
	IDs       []string `name:"id" help:"the IDs of the issuers to return"`
	IKIDs     []string `name:"ikid" help:"the key identifiers of the issuers to return, as their certificates carry them"`
	PageFlags `embed:""`
}

// Run the command
func (a *IssuerListCmd) Run(app App) error {
	status, err := parseIssuerStatus(a.Status)
	if err != nil {
		return err
	}
	typ, err := parseAuthorityType(a.Type)
	if err != nil {
		return err
	}
	client, err := app.AdminClient()
	if err != nil {
		return err
	}
	res, err := client.ListIssuers(app.Context(), &privpb.ListAllIssuersRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
		Label:     a.Label,
		Status:    status,
		Type:      typ,
		IDs:       a.IDs,
		IKIDs:     a.IKIDs,
		Limit:     a.Limit,
		Cursor:    a.Cursor,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// IssuerGetCmd returns an issuer of an org
type IssuerGetCmd struct {
	OrgScope `embed:""`
	ID       string `arg:"" optional:"" help:"the ID of the issuer"`
	Label    string `help:"the label of the issuer, resolved in the project then in the org"`
	IKID     string `help:"the key identifier of the issuer"`
}

// Run the command
func (a *IssuerGetCmd) Run(app App) error {
	if a.ID == "" && a.Label == "" && a.IKID == "" {
		return errors.New("issuer ID, label or key identifier is required")
	}
	client, err := app.BackendClient()
	if err != nil {
		return err
	}
	res, err := client.GetIssuer(app.Context(), &privpb.GetIssuerRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
		ID:        a.ID,
		Label:     a.Label,
		IKID:      a.IKID,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}

// IssuerRegisterCmd creates an issuer of an org: a self-signed root with a
// CA profile of the org, an issuer signed by a parent of the same scope
// (an issuer of the org, org-wide or of the same project), or, without a
// parent, a pending issuer whose CSR another tier signs (`ca issuer
// request`, `sign`, `activate`)
type IssuerRegisterCmd struct {
	OrgScope       `embed:""`
	Label          string `required:"" help:"the label of the issuer, unique in the org and project"`
	Type           string `required:"" help:"the type: Root|Intermediate|Issuing|Shaken|ShakenDelegated"`
	SubjectFlags   `embed:""`
	SAN            []string `name:"san" help:"the subject alternative names of the issuer certificate"`
	KeyFlags       `embed:""`
	Parent         string `help:"the ID of the signing issuer; empty for a root, or for a pending issuer with a CSR"`
	Profile        string `help:"the CA profile the parent signs with, or a root signs itself with"`
	IssuerSettings `embed:""`
	CeremonyFlags  `embed:""`
}

// Run the command
func (a *IssuerRegisterCmd) Run(app App) error {
	typ, err := parseAuthorityType(a.Type)
	if err != nil {
		return err
	}
	if typ == pb.AuthorityType_Unknown {
		return errors.New("type is required")
	}
	subject := a.Subject()
	if subject == nil {
		return errors.New("subject is required: --cn")
	}
	req := &privpb.RegisterIssuerRequest{
		OrgID:       a.Org,
		ProjectID:   a.Project,
		Label:       a.Label,
		Type:        typ,
		Subject:     subject,
		KeySpec:     a.Spec(),
		KeyProvider: a.KeyProvider,
		ParentID:    a.Parent,
		Profile:     a.Profile,
		Config:      a.Config(),
		SAN:         a.SAN,
	}
	if a.Ceremony {
		return a.create(app, &privpb.CreateCeremonyRequest{
			OrgID:     a.Org,
			ProjectID: a.Project,
			IssuerKey: req,
		})
	}
	client, err := app.BackendClient()
	if err != nil {
		return err
	}
	res, err := client.RegisterIssuer(app.Context(), req)
	if err != nil {
		return err
	}
	return app.Print(res)
}

// IssuerImportCmd registers an issuer of an org from an existing
// certificate and its key: a key of a crypto provider by its URI, or a PEM
// key that the service stores wrapped
type IssuerImportCmd struct {
	OrgScope       `embed:""`
	Label          string `required:"" help:"the label of the issuer, unique in the org and project"`
	Type           string `required:"" help:"the type: Root|Intermediate|Issuing|Shaken|ShakenDelegated"`
	Certificate    string `required:"" help:"the PEM file of the issuer certificate"`
	Intermediates  string `help:"the PEM file of the intermediate CA certificates"`
	Root           string `help:"the PEM file of the root CA certificate"`
	KeyURI         string `name:"key-uri" help:"the URI of the key in a crypto provider, e.g. pkcs11:...; its label there starts with trustyca/{org}/{project}/, with 0 for no project"`
	KeyFile        string `help:"the PEM file of the private key, stored protected by the service; not with --ceremony, which stores its request"`
	IssuerSettings `embed:""`
	CeremonyFlags  `embed:""`
}

// Run the command
func (a *IssuerImportCmd) Run(app App) error {
	typ, err := parseAuthorityType(a.Type)
	if err != nil {
		return err
	}
	if typ == pb.AuthorityType_Unknown {
		return errors.New("type is required")
	}
	if (a.KeyURI == "") == (a.KeyFile == "") {
		return errors.New("one of --key-uri and --key-file is required")
	}
	if a.Ceremony && a.KeyFile != "" {
		return errors.New("a ceremony takes no private key: import the key by --key-uri")
	}
	cert, err := readPEM(a.Certificate, "certificate")
	if err != nil {
		return err
	}
	intermediates, err := readPEM(a.Intermediates, "intermediates")
	if err != nil {
		return err
	}
	root, err := readPEM(a.Root, "root")
	if err != nil {
		return err
	}
	key, err := readPEM(a.KeyFile, "key")
	if err != nil {
		return err
	}
	req := &privpb.ImportIssuerRequest{
		OrgID:         a.Org,
		ProjectID:     a.Project,
		Label:         a.Label,
		Type:          typ,
		Certificate:   cert,
		Intermediates: intermediates,
		Root:          root,
		KeyURI:        a.KeyURI,
		KeyPem:        key,
		Config:        a.Config(),
	}
	if a.Ceremony {
		return a.create(app, &privpb.CreateCeremonyRequest{
			OrgID:        a.Org,
			ProjectID:    a.Project,
			IssuerImport: req,
		})
	}
	client, err := app.BackendClient()
	if err != nil {
		return err
	}
	res, err := client.ImportIssuer(app.Context(), req)
	if err != nil {
		return err
	}
	return app.Print(res)
}

// IssuerRequestCmd writes the certificate request of a pending issuer to a
// file: the request step of a tier. The file goes to the tier that signs
// it, and the people of this tier read the SHA-256 of the request, which
// the command prints with the issuer, out to the people of that tier.
type IssuerRequestCmd struct {
	Org     string `required:"" help:"the ID of the org"`
	Project string `help:"the ID of the project the issuer belongs to; empty for any"`
	ID      string `arg:"" help:"the ID of the pending issuer"`
	Out     string `required:"" help:"the PEM file to write the certificate request to; a file that exists is not replaced"`
}

// Run the command
func (a *IssuerRequestCmd) Run(app App) (err error) {
	files, err := clioutput.Reserve(a.Out)
	if err != nil {
		return err
	}
	defer files.Release(&err)
	client, err := app.BackendClient()
	if err != nil {
		return err
	}
	res, err := client.GetIssuer(app.Context(), &privpb.GetIssuerRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
		ID:        a.ID,
	})
	if err != nil {
		return err
	}
	if res.Status != pb.IssuerStatus_Pending || res.Csr == "" {
		return errors.Errorf("issuer %s is not pending: it has no certificate request", res.ID)
	}
	if a.Project != "" && res.ProjectID != a.Project {
		return errors.Errorf("issuer %s is not of the project %s", res.ID, a.Project)
	}
	err = files.Write(res.Csr)
	if err != nil {
		return err
	}
	return app.Print(res)
}

// SignedFiles are the files a signing step writes for the tier that
// activates its issuer with them: the certificate, the CA certificates
// between it and the root, and the root. A file that exists is never
// replaced.
type SignedFiles struct {
	Certificate   string `help:"the PEM file to write the signed certificate to"`
	Intermediates string `help:"the PEM file to write the CA certificates between the certificate and the root to; it is empty when the root signed"`
	Root          string `help:"the PEM file to write the root certificate to"`
}

// named reports that a file is named
func (f *SignedFiles) named() bool {
	return f.Certificate != "" || f.Intermediates != "" || f.Root != ""
}

// reserve requires all three files before the signing step.
func (f *SignedFiles) reserve() (*clioutput.Files, error) {
	if f.Certificate == "" || f.Intermediates == "" || f.Root == "" {
		return nil, errors.New("the files of the signed certificate are required: --certificate, --intermediates and --root")
	}
	return clioutput.Reserve(f.Certificate, f.Intermediates, f.Root)
}

// writeSigned keeps the certificate ID in the error for recovery.
func writeSigned(files *clioutput.Files, res *pb.IssuerCertificateResponse) error {
	cert := res.GetCertificate()
	if cert == nil || cert.Pem == "" {
		return errors.New("the answer has no certificate")
	}
	err := files.Write(cert.Pem, res.Intermediates, res.Root)
	if err != nil {
		return errors.Wrapf(err, "certificate %s was issued but could not be saved", cert.ID)
	}
	return nil
}

// IssuerSignCmd signs the certificate request of a subordinate CA whose key
// is in another tier: the signing step. It writes what the other tier
// activates its issuer with, the certificate, the CA certificates between
// it and the root and the root, and prints the SHA-256 of the request and
// of the certificate for the people of the two tiers to compare. With
// --ceremony nothing is signed and no file is written: `ca ceremony
// execute` signs and writes the files once the ceremony is approved.
type IssuerSignCmd struct {
	Org           string `required:"" help:"the ID of the org of the signing issuer"`
	Project       string `help:"the ID of the project of the signing issuer; empty for an org-wide one"`
	Issuer        string `required:"" help:"the ID of the signing issuer"`
	Profile       string `required:"" help:"the CA profile of the signing issuer"`
	Request       string `required:"" help:"the PEM file of the certificate request of the subordinate CA"`
	Sha256        string `name:"sha256" help:"the SHA-256 of the request as the people of the subordinate tier gave it; the request is refused when it differs"`
	NotAfter      string `help:"the end of the validity in RFC3339 format, to shorten the one of the profile"`
	Label         string `help:"the label of the certificate record"`
	SignedFiles   `embed:""`
	CeremonyFlags `embed:""`
}

// Run the command
func (a *IssuerSignCmd) Run(app App) (err error) {
	request, err := readPEM(a.Request, "certificate request")
	if err != nil {
		return err
	}
	req := &privpb.SignIssuerCertificateRequest{
		OrgID:         a.Org,
		ProjectID:     a.Project,
		IssuerID:      a.Issuer,
		Profile:       a.Profile,
		Request:       request,
		RequestSha256: a.Sha256,
		NotAfter:      a.NotAfter,
		Label:         a.Label,
	}
	if a.Ceremony {
		if a.named() {
			return errors.New("a ceremony signs nothing yet: name the files with 'ca ceremony execute'")
		}
		return a.create(app, &privpb.CreateCeremonyRequest{
			OrgID:             a.Org,
			ProjectID:         a.Project,
			IssuerCertificate: req,
		})
	}
	files, err := a.reserve()
	if err != nil {
		return err
	}
	defer files.Release(&err)
	client, err := app.BackendClient()
	if err != nil {
		return err
	}
	res, err := client.SignIssuerCertificate(app.Context(), req)
	if err != nil {
		return err
	}
	if err = writeSigned(files, res); err != nil {
		if res.GetCertificate() == nil {
			return err
		}
		return errors.Join(err, app.Print(res))
	}
	return app.Print(res)
}

// IssuerActivateCmd sets the certificate another tier signed for a pending
// issuer and activates it: the activation step. The files are those the
// signing step wrote.
type IssuerActivateCmd struct {
	Org           string `required:"" help:"the ID of the org"`
	Project       string `help:"the ID of the project the issuer belongs to; empty for any"`
	ID            string `arg:"" help:"the ID of the pending issuer"`
	Certificate   string `required:"" help:"the PEM file of the signed issuer certificate"`
	Intermediates string `help:"the PEM file of the intermediate CA certificates"`
	Root          string `help:"the PEM file of the root CA certificate"`
	Sha256        string `name:"sha256" help:"the SHA-256 of the certificate as the people of the signing tier gave it; a file with another certificate is refused"`
	CeremonyFlags `embed:""`
}

// Run the command
func (a *IssuerActivateCmd) Run(app App) error {
	cert, err := readPEM(a.Certificate, "certificate")
	if err != nil {
		return err
	}
	err = checkCertificateDigest(cert, a.Sha256)
	if err != nil {
		return err
	}
	intermediates, err := readPEM(a.Intermediates, "intermediates")
	if err != nil {
		return err
	}
	root, err := readPEM(a.Root, "root")
	if err != nil {
		return err
	}
	req := &privpb.ActivateIssuerRequest{
		OrgID:         a.Org,
		ProjectID:     a.Project,
		ID:            a.ID,
		Certificate:   cert,
		Intermediates: intermediates,
		Root:          root,
	}
	if a.Ceremony {
		return a.create(app, &privpb.CreateCeremonyRequest{
			OrgID:            a.Org,
			ProjectID:        a.Project,
			IssuerActivation: req,
		})
	}
	client, err := app.BackendClient()
	if err != nil {
		return err
	}
	res, err := client.ActivateIssuer(app.Context(), req)
	if err != nil {
		return err
	}
	return app.Print(res)
}

// IssuerDeleteCmd removes a pending issuer whose request is given up: its
// key is destroyed in its provider and its label is free again. An issuer
// that was ever active is archived and destroyed, never deleted. It also
// removes an upstream CA of the org (status External), once no issuer of
// the org is under it: the certificate and the CRL of that CA are then
// served only while another org is under it.
type IssuerDeleteCmd struct {
	Org     string `required:"" help:"the ID of the org"`
	Project string `help:"the ID of the project the issuer belongs to; empty for any"`
	ID      string `arg:"" help:"the ID of the pending issuer or of the upstream CA"`
}

// Run the command
func (a *IssuerDeleteCmd) Run(app App) error {
	client, err := app.BackendClient()
	if err != nil {
		return err
	}
	_, err = client.DeleteIssuer(app.Context(), &privpb.DeleteIssuerRequest{
		OrgID:     a.Org,
		ProjectID: a.Project,
		ID:        a.ID,
	})
	return err
}

// IssuerArchiveCmd archives an active issuer
type IssuerArchiveCmd struct {
	Org     string `required:"" help:"the ID of the org"`
	Project string `help:"the ID of the project the issuer belongs to; empty for any"`
	ID      string `arg:"" help:"the ID of the issuer"`
}

// Run the command
func (a *IssuerArchiveCmd) Run(app App) error {
	return updateIssuerStatus(app, a.Org, a.Project, a.ID, pb.IssuerStatus_Archived)
}

// IssuerDestroyCmd destroys the key of an archived issuer; its CRL and OCSP
// are no longer produced
type IssuerDestroyCmd struct {
	Org           string `required:"" help:"the ID of the org"`
	Project       string `help:"the ID of the project the issuer belongs to; empty for any"`
	ID            string `arg:"" help:"the ID of the issuer"`
	CeremonyFlags `embed:""`
}

// Run the command
func (a *IssuerDestroyCmd) Run(app App) error {
	if a.Ceremony {
		return a.create(app, &privpb.CreateCeremonyRequest{
			OrgID:     a.Org,
			ProjectID: a.Project,
			IssuerDestruction: &privpb.UpdateIssuerRequest{
				OrgID:     a.Org,
				ProjectID: a.Project,
				ID:        a.ID,
				Status:    pb.IssuerStatus_Destroyed,
			},
		})
	}
	return updateIssuerStatus(app, a.Org, a.Project, a.ID, pb.IssuerStatus_Destroyed)
}

// updateIssuerStatus moves an issuer of the org, of the project when one is
// named, to the status and prints it
func updateIssuerStatus(app App, orgID, projectID, id string, status pb.IssuerStatus_Enum) error {
	client, err := app.BackendClient()
	if err != nil {
		return err
	}
	res, err := client.UpdateIssuer(app.Context(), &privpb.UpdateIssuerRequest{
		OrgID:     orgID,
		ProjectID: projectID,
		ID:        id,
		Status:    status,
	})
	if err != nil {
		return err
	}
	return app.Print(res)
}
