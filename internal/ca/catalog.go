package ca

import (
	"cmp"
	"slices"
	"strings"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db/model"
	"google.golang.org/protobuf/proto"
	"google.golang.org/protobuf/reflect/protoreflect"
)

// Catalog is the profile catalog of a deployment: the templates an org
// copies its profiles from. A template signs nothing and belongs to no org:
// the registry never resolves one, and a change of the catalog changes no
// profile an org has copied. The catalog does not change after it is built,
// so it is read without a lock; a nil catalog is an empty one.
type Catalog struct {
	// templates in the order of their labels
	templates []*pb.CertProfile
}

// LoadCatalog reads the catalog of a folder: one profile per file, in the
// YAML shape of the profiles of a ca-config file, named after its template
// (pbconv.LoadProfiles), read with read (nil is os.ReadFile). A folder without profiles and a template that does
// not validate are errors, so that a deployment starts with the catalog it
// was given or not at all.
func LoadCatalog(dir string, read pbconv.FileReader) (*Catalog, error) {
	templates, err := pbconv.LoadProfiles(dir, read)
	if err != nil {
		return nil, err
	}
	return NewCatalog(templates)
}

// NewCatalog returns the catalog of the templates. The label of a template
// is its name; a template is validated as the authority will sign with its
// copy, and carries nothing of a row: no ID, scope, status or times.
func NewCatalog(templates []*pb.CertProfile) (*Catalog, error) {
	c := &Catalog{
		templates: make([]*pb.CertProfile, 0, len(templates)),
	}
	for _, t := range templates {
		if t == nil {
			return nil, errors.New("profile template is required")
		}
		def, ok := proto.Clone(t).(*pb.CertProfile)
		if !ok {
			return nil, errors.New("invalid profile template type")
		}
		def.Label = strings.TrimSpace(def.Label)
		def.IssuerLabel = strings.TrimSpace(def.IssuerLabel)
		clearProfileIdentity(def)
		def.Template = ""
		def.Status = pb.ItemStatus_Unknown
		if def.Label == "" {
			return nil, errors.New("profile template has no name")
		}
		if len(def.Label) > model.MaxLenForLabel {
			return nil, errors.Errorf("profile template name is longer than %d: %s", model.MaxLenForLabel, def.Label)
		}
		if len(def.IssuerLabel) > model.MaxLenForLabel {
			return nil, errors.Errorf("profile template %s: issuer label is longer than %d", def.Label, model.MaxLenForLabel)
		}
		if _, err := pbconv.ProfileFromPb(def); err != nil {
			return nil, errors.WithMessagef(err, "profile template %s", def.Label)
		}
		if c.find(def.Label) != nil {
			return nil, errors.Errorf("duplicate profile template: %s", def.Label)
		}
		c.templates = append(c.templates, def)
	}
	slices.SortFunc(c.templates, func(a, b *pb.CertProfile) int {
		return cmp.Compare(a.Label, b.Label)
	})
	return c, nil
}

// Len returns the number of templates
func (c *Catalog) Len() int {
	if c == nil {
		return 0
	}
	return len(c.templates)
}

// Templates returns a copy of the templates, in the order of their labels
func (c *Catalog) Templates() []*pb.CertProfile {
	res := make([]*pb.CertProfile, 0, c.Len())
	if c == nil {
		return res
	}
	for _, t := range c.templates {
		res = append(res, cloneProfile(t))
	}
	return res
}

// Template returns a copy of the template with the name, or
// ErrTemplateNotFound
func (c *Catalog) Template(name string) (*pb.CertProfile, error) {
	t := c.find(name)
	if t == nil {
		return nil, errors.WithMessage(ErrTemplateNotFound, name)
	}
	return cloneProfile(t), nil
}

// Profile returns the definition of a profile an org copies from the
// template: the template with the fields the changes set, and the name of
// the template in Template. A field that is set replaces the one of the
// template whole, a list and a message too; an empty value or a false flag
// is not set, so it keeps the value of the template. The label is the name
// of the template unless the changes give one. The result is not validated:
// its label and issuer label are the caller's to check, as those of any
// profile.
func (c *Catalog) Profile(template string, changes *pb.CertProfile) (*pb.CertProfile, error) {
	def, err := c.Template(template)
	if err != nil {
		return nil, err
	}
	if changes != nil {
		// the values of the clone are the result's alone
		src := cloneProfile(changes).ProtoReflect()
		dst := def.ProtoReflect()
		src.Range(func(fd protoreflect.FieldDescriptor, v protoreflect.Value) bool {
			dst.Set(fd, v)
			return true
		})
	}
	clearProfileIdentity(def)
	def.Template = template
	return def, nil
}

// find returns the template with the name, which is not to be changed
func (c *Catalog) find(name string) *pb.CertProfile {
	if c == nil {
		return nil
	}
	for _, t := range c.templates {
		if t.Label == name {
			return t
		}
	}
	return nil
}

// clearProfileIdentity removes what a row gives a profile and a definition
// does not carry: the ID, the scope and the times
func clearProfileIdentity(p *pb.CertProfile) {
	p.ID = ""
	p.OrgID = ""
	p.ProjectID = ""
	p.CreatedAt = ""
	p.UpdatedAt = ""
}

// cloneProfile returns a deep copy of a profile definition
func cloneProfile(p *pb.CertProfile) *pb.CertProfile {
	res, ok := proto.Clone(p).(*pb.CertProfile)
	if !ok {
		// proto.Clone returns the type it was given
		return new(pb.CertProfile)
	}
	return res
}
