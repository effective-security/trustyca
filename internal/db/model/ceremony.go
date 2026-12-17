package model

import (
	"crypto/sha256"
	"encoding/hex"
	"slices"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/xdb"
)

// The approval policy of a scope nobody set one for, and its bounds
const (
	// DefaultApprovals is the number of approvals of the default policy:
	// the one who asks acts alone
	DefaultApprovals uint32 = 1
	// DefaultCeremonyTTL is how long a ceremony waits by default
	DefaultCeremonyTTL = 7 * 24 * time.Hour
	// MinCeremonyTTL is the shortest time a policy lets a ceremony wait
	MinCeremonyTTL = time.Hour
	// MaxCeremonyTTL is the longest time a policy lets a ceremony wait
	MaxCeremonyTTL = 90 * 24 * time.Hour
	// MaxLenForDescription is the limit of a description, a comment and a
	// stored error
	MaxLenForDescription = 1024
	// MaxLenForPrincipal is the limit of the identity of an approver
	MaxLenForPrincipal = 64
)

// principalUserPrefix starts the principal of a user: a person counts once
// by this value
const principalUserPrefix = "user:"

// UserPrincipal returns the identity an approval is counted by for a user
func UserPrincipal(userID xdb.ID) string {
	return principalUserPrefix + xdb.IDString(userID.UInt64())
}

// CeremonyDigest returns the digest of a frozen request: the SHA-256 of its
// bytes in hex. It is what an approver approves and what is executed.
func CeremonyDigest(request []byte) string {
	sum := sha256.Sum256(request)
	return hex.EncodeToString(sum[:])
}

// DefaultPolicy returns the policy of a scope without a row: one approval
// and the default time to wait. It has no ID and no timestamps.
func DefaultPolicy(orgID xdb.ID) *CaPolicy {
	return &CaPolicy{
		OrgID:       orgID,
		Approvals:   DefaultApprovals,
		CeremonyTTL: int64(DefaultCeremonyTTL / time.Second),
	}
}

// Validate returns error if the model is not valid
func (m *CaPolicy) Validate() error {
	if err := validateTenancy(m.OrgID); err != nil {
		return err
	}
	if m.Approvals < 1 {
		return errors.New("invalid approvals: at least one is required")
	}
	ttl := m.TTL()
	if ttl < MinCeremonyTTL || ttl > MaxCeremonyTTL {
		return errors.Errorf("invalid ceremony TTL: %s", ttl.String())
	}
	return nil
}

// TTL returns how long a ceremony of the policy waits
func (m *CaPolicy) TTL() time.Duration {
	return time.Duration(m.CeremonyTTL) * time.Second
}

// SetTTL sets how long a ceremony of the policy waits, in whole seconds
func (m *CaPolicy) SetTTL(ttl time.Duration) {
	m.CeremonyTTL = int64(ttl / time.Second)
}

// Pb converts model to proto
func (m *CaPolicy) Pb() *pb.ApprovalPolicy {
	return &pb.ApprovalPolicy{
		OrgID:       m.OrgID.String(),
		ProjectID:   m.ProjectID.String(),
		Approvals:   m.Approvals,
		CeremonyTTL: m.TTL().String(),
		UpdatedAt:   m.UpdatedAt.String(),
	}
}

// ceremonyWaits lists the statuses of a ceremony that still waits for a
// move, and so expires
var ceremonyWaits = []pb.CeremonyStatus_Enum{
	pb.CeremonyStatus_Pending,
	pb.CeremonyStatus_Approved,
	pb.CeremonyStatus_Failed,
}

// CeremonyWaits returns the statuses of a ceremony that still waits for a
// move: Pending, Approved and Failed. A ceremony in one of them past its
// ExpiresAt is Expired.
func CeremonyWaits() []pb.CeremonyStatus_Enum {
	return slices.Clone(ceremonyWaits)
}

// Validate returns error if the model is not valid
func (m *Ceremony) Validate() error {
	if err := validateTenancy(m.OrgID); err != nil {
		return err
	}
	if m.Type == pb.CeremonyType_Unknown {
		return errors.New("invalid ceremony type")
	}
	if m.Status == pb.CeremonyStatus_Unknown {
		return errors.New("invalid ceremony status")
	}
	if err := validateLength("label", m.Label, MaxLenForLabel, true); err != nil {
		return err
	}
	if err := validateLength("description", m.Description, MaxLenForDescription, false); err != nil {
		return err
	}
	if len(m.Request) == 0 {
		return errors.New("invalid ceremony request: required")
	}
	if len(m.Digest) != MaxLenForSha256 || m.Digest != CeremonyDigest(m.Request) {
		return errors.New("invalid ceremony digest")
	}
	if m.Required < 1 {
		return errors.New("invalid required approvals")
	}
	if m.RequestedBy.IsZero() {
		return errors.New("invalid requester: required")
	}
	if err := validateLength("requester", m.Requester, xdb.MaxLenForEmail, false); err != nil {
		return err
	}
	if m.ExpiresAt.IsZero() {
		return errors.New("invalid expiration time: required")
	}
	return nil
}

// StatusAt returns the status of the ceremony at the time: Expired for a
// ceremony that still waited when its ExpiresAt passed, else the stored
// status. The row is never rewritten as Expired.
func (m *Ceremony) StatusAt(now time.Time) pb.CeremonyStatus_Enum {
	if m.Waits() && !m.ExpiresAt.IsZero() && !now.Before(m.ExpiresAt.UTC()) {
		return pb.CeremonyStatus_Expired
	}
	return m.Status
}

// Waits returns true when the stored status still waits for a move
func (m *Ceremony) Waits() bool {
	return slices.Contains(ceremonyWaits, m.Status)
}

// GetPreview returns the stored preview
func (m *Ceremony) GetPreview() (*pb.CeremonyPreview, error) {
	p := new(pb.CeremonyPreview)
	err := m.Preview.Unmarshal(p)
	if err != nil {
		return nil, errors.WithMessagef(err, "invalid preview of ceremony %s", xdb.IDString(m.ID.UInt64()))
	}
	return p, nil
}

// SetPreview stores the preview
func (m *Ceremony) SetPreview(p *pb.CeremonyPreview) error {
	if p == nil {
		p = new(pb.CeremonyPreview)
	}
	j, err := MarshalJSONValue(p)
	if err != nil {
		return err
	}
	m.Preview = j
	return nil
}

// Pb converts model to proto with the status at the time, without the
// request and the approvals: the caller adds them
func (m *Ceremony) Pb(now time.Time) (*pb.Ceremony, error) {
	preview, err := m.GetPreview()
	if err != nil {
		return nil, err
	}
	return &pb.Ceremony{
		ID:          m.ID.String(),
		OrgID:       m.OrgID.String(),
		ProjectID:   m.ProjectID.String(),
		Type:        m.Type,
		Status:      m.StatusAt(now),
		Label:       m.Label,
		Description: m.Description,
		Digest:      m.Digest,
		Required:    m.Required,
		RequestedBy: m.RequestedBy.String(),
		Requester:   m.Requester,
		Preview:     preview,
		RefID:       m.RefID.String(),
		Error:       m.Error,
		ExpiresAt:   m.ExpiresAt.String(),
		ExecutedAt:  m.ExecutedAt.String(),
		ExecutedBy:  m.ExecutedBy,
		CreatedAt:   m.CreatedAt.String(),
		UpdatedAt:   m.UpdatedAt.String(),
	}, nil
}

// NextPage returns the next page of the result
func (v *CeremonyResult) NextPage() *pb.NextPage {
	return nextPage(v.HasNextPage, v.Cursor)
}

// IDs returns the IDs of the rows
func (v CeremonySlice) IDs() []uint64 {
	ids := make([]uint64, len(v))
	for i, r := range v {
		ids[i] = r.ID.UInt64()
	}
	return ids
}

// Validate returns error if the model is not valid
func (m *CeremonyApproval) Validate() error {
	if err := validateTenancy(m.OrgID); err != nil {
		return err
	}
	if m.CeremonyID.IsZero() {
		return errors.New("invalid ceremony ID: required")
	}
	if err := validateLength("principal", m.Principal, MaxLenForPrincipal, true); err != nil {
		return err
	}
	if err := validateLength("email", m.Email, xdb.MaxLenForEmail, false); err != nil {
		return err
	}
	if m.Decision == pb.ApprovalDecision_Unknown {
		return errors.New("invalid decision")
	}
	if err := validateLength("comment", m.Comment, MaxLenForDescription, false); err != nil {
		return err
	}
	if len(m.Digest) != MaxLenForSha256 {
		return errors.New("invalid digest")
	}
	return nil
}

// Pb converts model to proto
func (m *CeremonyApproval) Pb() *pb.CeremonyApproval {
	return &pb.CeremonyApproval{
		Principal: m.Principal,
		Email:     m.Email,
		Decision:  m.Decision,
		Comment:   m.Comment,
		Digest:    m.Digest,
		CreatedAt: m.CreatedAt.String(),
	}
}

// ByCeremony groups the decisions by the ID of their ceremony, in the order
// of the slice
func (v CeremonyApprovalSlice) ByCeremony() map[uint64][]*pb.CeremonyApproval {
	res := make(map[uint64][]*pb.CeremonyApproval)
	for _, a := range v {
		id := a.CeremonyID.UInt64()
		res[id] = append(res[id], a.Pb())
	}
	return res
}

// Approved counts the approvals among the decisions
func (v CeremonyApprovalSlice) Approved() uint32 {
	var n uint32
	for _, a := range v {
		if a.Decision == pb.ApprovalDecision_Approved {
			n++
		}
	}
	return n
}
