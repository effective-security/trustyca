package model

import (
	"regexp"
	"slices"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/lib/pq"
)

// Limits of the key providers of an org
const (
	// MaxKeyProviders is the number of key providers an org can register
	MaxKeyProviders = 32
	// MaxLenForKeyProviderDescription is the length of a description
	MaxLenForKeyProviderDescription = 1024
	// minLenForExternalID is the length of 128 random bits in hex: an
	// external ID that can be guessed protects no role
	minLenForExternalID = 32
)

// keyProviderName is the form of the name of a key provider
var keyProviderName = regexp.MustCompile(`^[A-Za-z0-9][A-Za-z0-9._-]*$`)

// KeyProviderConfig is the document of key_provider.config: where the
// account of the org is, and the public part of its credentials
type KeyProviderConfig struct {
	// Region of an AWS provider
	Region string `json:"region,omitempty"`
	// KeyRing of a Google Cloud provider
	KeyRing string `json:"key_ring,omitempty"`
	// RoleARN is the role the service assumes; empty for the other forms of
	// credentials, which key_provider.credentials holds wrapped
	RoleARN string `json:"role_arn,omitempty"`
	// Identity is what the service signs in as: the ARN of the role, the ID
	// of the access key or the email of the service account; empty while the
	// provider has no credentials
	Identity string `json:"identity,omitempty"`
	// Account is the ID of the AWS account that the first verified
	// credentials belong to. It never changes: the keys of the provider, and
	// what was approved for it, are of that account. A Google Cloud provider
	// has none, since its key ring names the project.
	Account string `json:"account,omitempty"`
}

// Validate returns error if the model is not valid. The form of the region,
// of the key ring and of the credentials is checked by internal/ca, which
// uses them.
func (m *KeyProvider) Validate() error {
	if err := validateTenancy(m.OrgID); err != nil {
		return err
	}
	if err := validateLength("name", m.Name, MaxLenForLabel, true); err != nil {
		return err
	}
	if !keyProviderName.MatchString(m.Name) {
		return errors.New("invalid name: letters, digits, '.', '_' and '-' are allowed, the first a letter or a digit")
	}
	if err := validateLength("description", m.Description, MaxLenForKeyProviderDescription, false); err != nil {
		return err
	}
	switch m.Cloud {
	case pb.KeyProviderCloud_AWS:
		if len(m.ExternalID) < minLenForExternalID {
			return errors.New("invalid external ID: too short")
		}
		if err := validateLength("external ID", m.ExternalID, MaxLenForLabel, true); err != nil {
			return err
		}
	case pb.KeyProviderCloud_GCP:
		if m.ExternalID != "" {
			return errors.New("invalid external ID: only a role of AWS has one")
		}
	default:
		return errors.New("invalid cloud")
	}
	for _, typ := range m.GetTypes() {
		if _, ok := pb.AuthorityType_Enum_name[int32(typ)]; !ok || typ == pb.AuthorityType_Unknown {
			return errors.Errorf("invalid authority type: %d", typ)
		}
	}
	cfg, err := m.GetConfig()
	if err != nil {
		return err
	}
	if cfg.RoleARN != "" && m.Credentials != "" {
		return errors.New("invalid credentials: a role has no secret")
	}
	switch m.Status {
	case pb.KeyProviderStatus_Pending:
	case pb.KeyProviderStatus_Active:
		if cfg.RoleARN == "" && m.Credentials == "" {
			return errors.New("invalid credentials: required for an active key provider")
		}
		if m.VerifiedAt.IsZero() {
			return errors.New("invalid verification time: required for an active key provider")
		}
	default:
		return errors.New("invalid key provider status")
	}
	return nil
}

// GetTypes returns the authority types whose keys the provider takes; empty
// when it takes every type
func (m *KeyProvider) GetTypes() []pb.AuthorityType_Enum {
	if len(m.Types) == 0 {
		return nil
	}
	types := make([]pb.AuthorityType_Enum, len(m.Types))
	for i, typ := range m.Types {
		types[i] = pb.AuthorityType_Enum(typ)
	}
	return types
}

// SetTypes sets the authority types, each once and in their order
func (m *KeyProvider) SetTypes(types []pb.AuthorityType_Enum) {
	list := make(pq.Int64Array, len(types))
	for i, typ := range types {
		list[i] = int64(typ)
	}
	slices.Sort(list)
	m.Types = slices.Compact(list)
}

// GetConfig returns the settings; an empty column returns empty settings,
// never nil
func (m *KeyProvider) GetConfig() (*KeyProviderConfig, error) {
	cfg := new(KeyProviderConfig)
	err := m.Config.Unmarshal(cfg)
	if err != nil {
		return nil, errors.WithMessagef(err, "invalid config of key provider %s", m.ID.String())
	}
	return cfg, nil
}

// SetConfig stores the settings
func (m *KeyProvider) SetConfig(cfg *KeyProviderConfig) error {
	j, err := MarshalJSONValue(cfg)
	if err != nil {
		return err
	}
	m.Config = j
	return nil
}

// HasCredentials says whether the org gave the provider credentials
func (m *KeyProvider) HasCredentials() (bool, error) {
	cfg, err := m.GetConfig()
	if err != nil {
		return false, err
	}
	return cfg.RoleARN != "" || m.Credentials != "", nil
}

// Pb converts model to proto; the wrapped credentials are never returned.
// The trust policy and the attributes of a key URI depend on the
// deployment, and internal/ca adds them.
func (m *KeyProvider) Pb() (*pb.OrgKeyProvider, error) {
	cfg, err := m.GetConfig()
	if err != nil {
		return nil, err
	}
	return &pb.OrgKeyProvider{
		ID:             m.ID.String(),
		OrgID:          m.OrgID.String(),
		Name:           m.Name,
		Description:    m.Description,
		Cloud:          m.Cloud,
		Status:         m.Status,
		AuthorityTypes: m.GetTypes(),
		Region:         cfg.Region,
		KeyRing:        cfg.KeyRing,
		Identity:       cfg.Identity,
		ExternalID:     m.ExternalID,
		VerifiedAt:     m.VerifiedAt.String(),
		RoleCheck:      m.RoleCheck,
		CheckedAt:      m.CheckedAt.String(),
		CreatedAt:      m.CreatedAt.String(),
		UpdatedAt:      m.UpdatedAt.String(),
	}, nil
}
