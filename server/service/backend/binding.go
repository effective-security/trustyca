package backend

import (
	"bytes"
	"crypto/sha256"
	"encoding/json"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/ca/pbconv"
	"github.com/effective-security/trustyca/internal/db/model"
	"google.golang.org/protobuf/proto"
)

// A zero field tag cannot start a protobuf. Keep old requests readable
// for audit, but require a new approval before executing an unbound one.
const bindingV1 = "\x00\x01"

func splitRequest(data []byte) []byte {
	const size = len(bindingV1) + sha256.Size
	if len(data) >= size && bytes.HasPrefix(data, []byte(bindingV1)) {
		return data[size:]
	}
	return data
}

// bindRequest prefixes the deterministic request with a digest of its
// resolved inputs. Exclude the clock, generated keys and serial numbers.
// Only public issuer data participates, never private key material.
func bindRequest(typ pb.CeremonyType_Enum, request proto.Message, op operation) ([]byte, error) {
	inputs := struct {
		Type                                           pb.CeremonyType_Enum
		Profile                                        *pb.CertProfile
		Provider, Manufacturer, Model                  string
		SignerProvider, Skid, Fingerprint, Chain, Root string
		Config                                         *pb.IssuerConfig
		TTL                                            int64
		// ProviderID is the row of the key provider of the org: another
		// provider under the same name needs new approvals. It is left out
		// for a provider of the deployment, whose requests keep their digest.
		ProviderID uint64 `json:",omitempty"`
	}{Type: typ}
	var issuer *model.Issuer
	switch o := op.(type) {
	case *registerIssuerOp:
		inputs.Provider = o.req.Provider.Name
		inputs.Manufacturer = o.req.Provider.Provider.Manufacturer()
		inputs.Model = o.req.Provider.Provider.Model()
		inputs.ProviderID = o.req.Provider.RowID
		if o.parent != nil {
			issuer = o.parent.Row
			inputs.Profile = pbconv.ProfileToPb(o.profileLabel, o.parent.Profile)
		} else if o.profile != nil {
			inputs.Profile = pbconv.ProfileToPb(o.profileLabel, o.profile)
		}
	case *signIssuerCertificateOp:
		issuer = o.res.Row
		inputs.Profile = pbconv.ProfileToPb(o.profile, o.res.Profile)
	case *importIssuerOp:
		issuer = o.row
		inputs.ProviderID = o.row.KeyProviderID.UInt64()
	case *activateIssuerOp:
		issuer = o.activated
	case *updateIssuerOp:
		issuer = o.row
	case *setPolicyOp:
		inputs.TTL = o.policy.CeremonyTTL
	default:
		return nil, errors.New("unsupported ceremony operation")
	}
	if issuer != nil {
		cfg, err := issuer.GetConfig()
		if err != nil {
			return nil, err
		}
		inputs.Config = cfg
		inputs.SignerProvider = issuer.KeyProvider
		inputs.Skid = issuer.Skid
		inputs.Fingerprint = issuer.Sha256
		inputs.Chain = issuer.ChainPem
		inputs.Root = issuer.RootPem
	}
	encoded, err := json.Marshal(inputs)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to encode ceremony inputs")
	}
	digest := sha256.Sum256(encoded)
	prefix := append([]byte(bindingV1), digest[:]...)
	data, err := proto.MarshalOptions{Deterministic: true}.MarshalAppend(prefix, request)
	if err != nil {
		return nil, errors.WithMessage(err, "unable to encode operation")
	}
	return data, nil
}
