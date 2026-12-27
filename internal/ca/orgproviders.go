package ca

import (
	"cmp"
	"context"
	"crypto"
	"crypto/rand"
	"encoding/hex"
	"encoding/json"
	"io"
	"regexp"
	"strings"
	"sync"
	"time"

	"github.com/cockroachdb/errors"
	"github.com/effective-security/trustyca/api/pb"
	"github.com/effective-security/trustyca/internal/db/model"
	"github.com/effective-security/xdb"
	"github.com/effective-security/xlog"
	"github.com/effective-security/xpki/v2/certutil"
	"github.com/effective-security/xpki/v2/cryptoprov"
	"github.com/effective-security/xpki/v2/cryptoprov/awskmscrypto"
	"github.com/effective-security/xpki/v2/cryptoprov/gcpkmscrypto"
	"github.com/effective-security/xpki/v2/csr"
	"github.com/effective-security/xpki/v2/dataprotection"
	"github.com/hashicorp/golang-lru/v2/expirable"
	"google.golang.org/grpc/status"
)

const (
	// orgProviderModelPrefix starts the model of a key provider of an org:
	// the ID of its row follows. The service sets it, so that the key URIs
	// of two orgs that both bring AWS KMS differ.
	orgProviderModelPrefix = "kp-"
	// externalIDBytes is the length of the random external ID of a role
	externalIDBytes = 32
	// temporaryKeyPrefix starts the ID of a temporary AWS access key
	temporaryKeyPrefix = "ASIA"
	// maxCredentialLen bounds a field of the credentials: a service account
	// key file is about 2.5 KB
	maxCredentialLen = 16 * 1024
	// verifyTimeout bounds the requests that verify a key provider
	verifyTimeout = 45 * time.Second
	// retireDelay is how long a replaced provider still works when the
	// deployment sets no other time: longer than the request limit of the
	// sample configuration (2 minutes)
	retireDelay = 5 * time.Minute

	// The attributes of the token configuration of a provider
	attrRegion      = "Region="
	attrKeyring     = "Keyring="
	attrEndpoint    = ",Endpoint="
	tokenConfigName = "key_provider.json"
)

// The strict forms of what ends in the comma-separated attributes of a token
// configuration and in the name of a host
var (
	awsRegionRE  = regexp.MustCompile(`^[a-z]{2,4}(-[a-z]{1,16}){1,3}-[0-9]{1,2}$`)
	gcpKeyRingRE = regexp.MustCompile(`^projects/[a-z0-9][a-z0-9.:-]{0,99}/locations/[a-z0-9-]{1,63}/keyRings/[a-zA-Z0-9_-]{1,63}$`)
	awsKeyIDRE   = regexp.MustCompile(`^[A-Z0-9]{16,128}$`)
	// awsPrincipalRE is one role or user: with the root of an account every
	// identity of the account could take the roles of the orgs
	awsPrincipalRE = regexp.MustCompile(`^arn:aws(-[a-z]+)*:iam::[0-9]{12}:(role|user)/[!-~]{1,576}$`)
	awsRoleRE      = regexp.MustCompile(`^arn:aws(-[a-z]+)*:iam::[0-9]{12}:role/([!-~]+/)?[a-zA-Z0-9_+=,.@-]{1,64}$`)
)

// KeyProviderStore reads the key providers of the orgs. Each method names
// the org, and a provider of another org is not found.
type KeyProviderStore interface {
	// GetKeyProvider returns a key provider of the org
	GetKeyProvider(ctx context.Context, orgID, id uint64) (*model.KeyProvider, error)
	// GetOrgKeyProviders returns the key providers of the org, oldest first
	GetOrgKeyProviders(ctx context.Context, orgID uint64) (model.KeyProviderSlice, error)
}

// OrgKeyProvidersConfig is what the deployment sets for the key providers of
// the orgs
type OrgKeyProvidersConfig struct {
	// Enabled lets the orgs register key providers and use them for new
	// issuers. Without it the issuers that have their key in one still work.
	Enabled bool
	// AWSPrincipal is the ARN the trust policy of a role names: what the
	// signing instances run as. A role is refused without it.
	AWSPrincipal string
	// AWSEndpoint is the address of a KMS emulator, for development
	AWSEndpoint string
	// TTL is how long a loaded provider is kept: a change made by another
	// instance is visible after it. Zero is DefaultCacheTTL.
	TTL time.Duration
	// Size is the number of providers kept in memory. Zero is
	// DefaultCacheSize.
	Size int
	// Load loads a crypto provider with the credentials of an org; nil is
	// cryptoprov.LoadProviderWithCredentials
	Load func(cfg cryptoprov.TokenConfig, creds *cryptoprov.Credentials) (cryptoprov.Provider, error)
	// CheckRole checks that a role is assumed with its external ID only; nil
	// is awskmscrypto.CheckRoleExternalID
	CheckRole func(ctx context.Context, cfg cryptoprov.TokenConfig, creds *cryptoprov.AWSCredentials) error
	// Account returns the ID of the AWS account of an access key; nil asks
	// the STS of the region. With AWSEndpoint it is always the same one: an
	// emulator has no STS and takes any access key.
	Account func(ctx context.Context, region string, creds *cryptoprov.AWSCredentials) (string, error)
	// RetireDelay is how long a replaced provider still works: a closed one
	// refuses to sign, so it is longer than a request runs, which can hold an
	// issuer built with it. Zero is five minutes.
	RetireDelay time.Duration
}

// OrgKeyProviders loads the key providers the orgs bring: an account of AWS
// KMS or of Google Cloud KMS, signed in to with the credentials of the org
// and never with the identity of the process.
//
// A provider is found by the ID of its row in its org, never by a key URI.
// The loaded ones are kept for the TTL; one whose row changed is replaced
// and retired, and Registry builds its issuers again. It is safe for
// concurrent use, and a nil value has no provider.
type OrgKeyProviders struct {
	store KeyProviderStore
	dp    dataprotection.Provider
	cfg   OrgKeyProvidersConfig
	// loaded has the providers by the ID of the row
	loaded *expirable.LRU[uint64, *KeyProvider]
	// mu serializes the changes of loaded. Loading makes no request to a
	// cloud.
	mu sync.Mutex
}

// Validate checks the settings that NewOrgKeyProviders refuses, which runs it:
// the endpoint and the AWS principal. It builds nothing, so what checks a
// configuration without building the providers runs it alone.
func (cfg *OrgKeyProvidersConfig) Validate() error {
	if strings.ContainsAny(cfg.AWSEndpoint, ",=") {
		return errors.New("invalid endpoint of the key providers of orgs")
	}
	if cfg.AWSPrincipal != "" && !awsPrincipalRE.MatchString(cfg.AWSPrincipal) {
		return errors.New("invalid AWS principal of the key providers of orgs: the ARN of an IAM role or user is expected")
	}
	return nil
}

// NewOrgKeyProviders returns the key providers of the orgs over their rows.
// The data protection provider wraps their credentials.
func NewOrgKeyProviders(store KeyProviderStore, dp dataprotection.Provider, cfg OrgKeyProvidersConfig) (*OrgKeyProviders, error) {
	if store == nil {
		return nil, errors.New("the store of the key providers is required")
	}
	if dp == nil {
		return nil, errors.New("the key providers of orgs need a data protection provider")
	}
	err := cfg.Validate()
	if err != nil {
		return nil, err
	}
	if cfg.Load == nil {
		cfg.Load = cryptoprov.LoadProviderWithCredentials
	}
	if cfg.CheckRole == nil {
		cfg.CheckRole = awskmscrypto.CheckRoleExternalID
	}
	if cfg.Account == nil {
		cfg.Account = accessKeyAccount
		if cfg.AWSEndpoint != "" {
			cfg.Account = emulatorAccount
		}
	}
	cfg.RetireDelay = cmp.Or(cfg.RetireDelay, retireDelay)
	o := &OrgKeyProviders{
		store: store,
		dp:    dp,
		cfg:   cfg,
	}
	o.loaded = expirable.NewLRU(cmp.Or(cfg.Size, DefaultCacheSize), o.retire, cmp.Or(cfg.TTL, DefaultCacheTTL))
	return o, nil
}

// Metadata returns what the deployment takes of the key providers of the
// orgs, for the server metadata: whether an org can register one, and whether
// with an AWS role, which needs the principal that its trust policy names. An
// instance without them, a nil receiver, takes none.
func (o *OrgKeyProviders) Metadata() *pb.OrgKeyProvidersMetadata {
	enabled := o.CheckEnabled() == nil
	return &pb.OrgKeyProvidersMetadata{
		Enabled: enabled,
		AWSRole: enabled && o.takesRoles(),
	}
}

// CheckEnabled returns ErrOrgKeyProvidersDisabled when the deployment takes
// no key provider of an org
func (o *OrgKeyProviders) CheckEnabled() error {
	if o == nil || !o.cfg.Enabled {
		return errors.WithStack(ErrOrgKeyProvidersDisabled)
	}
	return nil
}

// rows returns the key providers of the org that a new issuer can use; none
// when the feature is off
func (o *OrgKeyProviders) rows(ctx context.Context, orgID xdb.ID) (model.KeyProviderSlice, error) {
	if o.CheckEnabled() != nil {
		return nil, nil
	}
	rows, err := o.store.GetOrgKeyProviders(ctx, orgID.UInt64())
	if err != nil {
		return nil, errors.WithMessage(err, "unable to read the key providers of the org")
	}
	return rows, nil
}

// describeOrgProvider returns the key provider of a row without its crypto
// provider
func describeOrgProvider(row *model.KeyProvider) *KeyProvider {
	return &KeyProvider{
		Name:        row.Name,
		Description: row.Description,
		Types:       row.GetTypes(),
		Orgs:        []uint64{row.OrgID.UInt64()},
		RowID:       row.ID.UInt64(),
		Version:     row.UpdatedAt.UTC(),
	}
}

// byID returns the key provider of the org with the row ID: the one in
// memory, or the one of its row
func (o *OrgKeyProviders) byID(ctx context.Context, orgID, id uint64) (*KeyProvider, error) {
	if o == nil {
		return nil, errors.WithStack(ErrOrgKeyProvidersDisabled)
	}
	if kp, ok := o.loaded.Get(id); ok && kp.AdmitsOrg(xdb.NewID(orgID)) {
		return kp, nil
	}
	row, err := o.store.GetKeyProvider(ctx, orgID, id)
	if err != nil {
		if xdb.IsNotFoundError(err) {
			return nil, errors.WithStack(ErrKeyProviderNotFound)
		}
		return nil, errors.WithMessage(err, "unable to read the key provider")
	}
	return o.load(ctx, row)
}

// load returns the key provider of the row: the one in memory when the row
// is not newer, else a new one in its place
func (o *OrgKeyProviders) load(ctx context.Context, row *model.KeyProvider) (*KeyProvider, error) {
	if row.Status != pb.KeyProviderStatus_Active {
		return nil, errors.WithMessage(ErrKeyProviderNotActive, row.Name)
	}
	kp := describeOrgProvider(row)
	o.mu.Lock()
	defer o.mu.Unlock()
	if current, ok := o.loaded.Get(kp.RowID); ok && !kp.Version.After(current.Version) {
		return current, nil
	}
	creds, err := o.credentials(ctx, row)
	if err != nil {
		return nil, err
	}
	kp.Provider, err = o.open(row, creds)
	if err != nil {
		return nil, err
	}
	// Add does not retire what it replaces
	o.loaded.Remove(kp.RowID)
	o.loaded.Add(kp.RowID, kp)
	logger.ContextKV(ctx, xlog.DEBUG,
		"status", "key_provider_loaded",
		"key_provider_id", idString(row.ID),
		"org_id", idString(row.OrgID),
		"key_provider", row.Name)
	return kp, nil
}

// Refresh takes the row a change of this instance stored into memory: the
// provider and the issuers built with the former credentials are replaced
func (o *OrgKeyProviders) Refresh(ctx context.Context, row *model.KeyProvider) error {
	_, err := o.load(ctx, row)
	return err
}

// Forget drops the key provider from memory, after its row is deleted or
// found to be another one
func (o *OrgKeyProviders) Forget(id uint64) {
	if o == nil {
		return
	}
	o.mu.Lock()
	defer o.mu.Unlock()
	o.loaded.Remove(id)
}

// retire marks a provider that left the memory and closes it later. The
// cache calls it under its lock.
func (o *OrgKeyProviders) retire(_ uint64, kp *KeyProvider) {
	kp.retired.Store(true)
	time.AfterFunc(o.cfg.RetireDelay, func() {
		closeProvider(kp.Provider)
	})
}

// closeProvider ends the client of a crypto provider, when it has one
func closeProvider(prov cryptoprov.Provider) {
	c, ok := prov.(io.Closer)
	if !ok {
		return
	}
	err := c.Close()
	if err != nil {
		logger.KV(xlog.WARNING,
			"reason", "close_key_provider",
			"model", prov.Model(),
			"err", err.Error())
	}
}

// NewOrgKeyProviderRequest describes a key provider an org registers
type NewOrgKeyProviderRequest struct {
	// ID of the row, which the credentials are bound to
	ID xdb.ID
	// OrgID is the owning org
	OrgID xdb.ID
	// Name of the provider, unique in the org
	Name string
	// Description of the provider
	Description string
	// Cloud of the account
	Cloud pb.KeyProviderCloud_Enum
	// Region of an AWS provider
	Region string
	// KeyRing of a Google Cloud provider
	KeyRing string
	// Types are the authority types whose keys the provider takes
	Types []pb.AuthorityType_Enum
	// Credentials of the account; nil when the org gives them later
	Credentials *pb.KeyProviderCredentials
}

// NewRow returns the Pending row of a key provider an org registers, with its
// credentials wrapped. A provider of AWS gets the external ID of its roles,
// which stays with the row. A refused request is ErrInvalidKeyProvider.
func (o *OrgKeyProviders) NewRow(ctx context.Context, req *NewOrgKeyProviderRequest) (*model.KeyProvider, error) {
	err := o.CheckEnabled()
	if err != nil {
		return nil, err
	}
	row := &model.KeyProvider{
		ID:          req.ID,
		OrgID:       req.OrgID,
		Name:        strings.TrimSpace(req.Name),
		Description: req.Description,
		Cloud:       req.Cloud,
		Status:      pb.KeyProviderStatus_Pending,
	}
	row.SetTypes(req.Types)
	cfg := &model.KeyProviderConfig{
		Region:  req.Region,
		KeyRing: req.KeyRing,
	}
	err = checkLocation(row.Cloud, cfg)
	if err != nil {
		return nil, err
	}
	if row.Cloud == pb.KeyProviderCloud_AWS {
		id := make([]byte, externalIDBytes)
		_, err = rand.Read(id)
		if err != nil {
			return nil, errors.WithMessage(err, "unable to make an external ID")
		}
		row.ExternalID = hex.EncodeToString(id)
	}
	err = row.SetConfig(cfg)
	if err != nil {
		return nil, err
	}
	if req.Credentials != nil {
		row, err = o.WithCredentials(ctx, row, req.Credentials)
		if err != nil {
			return nil, err
		}
	}
	err = row.Validate()
	if err != nil {
		return nil, invalidKeyProvider("%s", err.Error())
	}
	return row, nil
}

// WithCredentials returns a copy of the row with other credentials: the ARN of
// a role in its settings, or the secret ones wrapped and bound to the row. The
// form of the credentials is checked (ErrInvalidKeyProvider), and nothing is
// asked of the cloud: Verify does it.
func (o *OrgKeyProviders) WithCredentials(ctx context.Context, row *model.KeyProvider, req *pb.KeyProviderCredentials) (*model.KeyProvider, error) {
	err := o.CheckEnabled()
	if err != nil {
		return nil, err
	}
	cfg, err := row.GetConfig()
	if err != nil {
		return nil, err
	}
	creds, identity, err := o.parseCredentials(row, req)
	if err != nil {
		return nil, err
	}
	res := *row
	res.Credentials = ""
	cfg.RoleARN = ""
	cfg.Identity = identity
	if creds.AWS != nil && creds.AWS.RoleARN != "" {
		cfg.RoleARN = creds.AWS.RoleARN
	} else {
		wrapped, err := dataprotection.ProtectObject(ctx, o.dp, &wrappedCredentials{
			ID:          row.ID.UInt64(),
			OrgID:       row.OrgID.UInt64(),
			Credentials: creds,
		})
		if err != nil {
			return nil, errors.WithMessage(err, "unable to protect the credentials")
		}
		res.Credentials = xdb.NULLString(wrapped)
	}
	err = res.SetConfig(cfg)
	if err != nil {
		return nil, err
	}
	// the crypto provider reads the credentials without a request, and
	// refuses what this package does not know to be wrong
	prov, err := o.open(&res, creds)
	if err != nil {
		if errors.Is(err, cryptoprov.ErrInvalidCredentials) {
			return nil, invalidKeyProvider("%s", err.Error())
		}
		return nil, err
	}
	closeProvider(prov)
	return &res, nil
}

// wrappedCredentials is the document of key_provider.credentials. The IDs
// bind it to its row: the credentials of one org, copied to the row of
// another in the DB, are refused.
type wrappedCredentials struct {
	ID          uint64                  `json:"id"`
	OrgID       uint64                  `json:"org_id"`
	Credentials *cryptoprov.Credentials `json:"credentials"`
}

// credentials returns the credentials of the row
func (o *OrgKeyProviders) credentials(ctx context.Context, row *model.KeyProvider) (*cryptoprov.Credentials, error) {
	cfg, err := row.GetConfig()
	if err != nil {
		return nil, err
	}
	if cfg.RoleARN != "" {
		return roleCredentials(cfg.RoleARN, row.ExternalID), nil
	}
	if row.Credentials == "" {
		return nil, errors.WithMessage(ErrInvalidKeyProvider, "the key provider has no credentials")
	}
	wrapped := new(wrappedCredentials)
	err = dataprotection.UnprotectObject(ctx, o.dp, row.Credentials.String(), wrapped)
	if err != nil {
		return nil, errors.WithMessagef(err, "unable to unprotect the credentials of key provider %s", idString(row.ID))
	}
	if wrapped.ID != row.ID.UInt64() || wrapped.OrgID != row.OrgID.UInt64() || wrapped.Credentials == nil {
		return nil, errors.Errorf("the credentials of key provider %s are of another one", idString(row.ID))
	}
	return wrapped.Credentials, nil
}

// roleCredentials are those of a role the process assumes
func roleCredentials(arn, externalID string) *cryptoprov.Credentials {
	return &cryptoprov.Credentials{
		AWS: &cryptoprov.AWSCredentials{
			RoleARN:    arn,
			ExternalID: externalID,
		},
	}
}

// parseCredentials checks that the request has the credentials of one form,
// of the cloud of the row, and returns them with the public name of what they
// sign in as. No error has a secret.
func (o *OrgKeyProviders) parseCredentials(row *model.KeyProvider, req *pb.KeyProviderCredentials) (*cryptoprov.Credentials, string, error) {
	if req == nil {
		return nil, "", invalidKeyProvider("credentials are required")
	}
	for _, val := range []string{req.RoleARN, req.AccessKeyID, req.SecretAccessKey, req.ServiceAccountKey} {
		if len(val) > maxCredentialLen {
			return nil, "", invalidKeyProvider("the credentials are too long")
		}
	}
	hasRole := req.RoleARN != ""
	hasAccessKey := req.AccessKeyID != "" || req.SecretAccessKey != ""
	hasAccountKey := req.ServiceAccountKey != ""
	switch row.Cloud {
	case pb.KeyProviderCloud_AWS:
		if hasAccountKey || hasRole == hasAccessKey {
			return nil, "", invalidKeyProvider("an AWS provider takes a role or an access key, one of them")
		}
		if hasRole {
			if o.cfg.AWSPrincipal == "" {
				return nil, "", invalidKeyProvider("the server takes no role: use an access key")
			}
			if !awsRoleRE.MatchString(req.RoleARN) {
				return nil, "", invalidKeyProvider("invalid ARN of a role")
			}
			return roleCredentials(req.RoleARN, row.ExternalID), req.RoleARN, nil
		}
		if strings.HasPrefix(req.AccessKeyID, temporaryKeyPrefix) {
			return nil, "", invalidKeyProvider("a temporary access key is not renewed: use the key of an IAM user, or a role")
		}
		if !awsKeyIDRE.MatchString(req.AccessKeyID) || req.SecretAccessKey == "" {
			return nil, "", invalidKeyProvider("an access key needs its ID and its secret")
		}
		return &cryptoprov.Credentials{
			AWS: &cryptoprov.AWSCredentials{
				AccessKeyID:     req.AccessKeyID,
				SecretAccessKey: req.SecretAccessKey,
			},
		}, req.AccessKeyID, nil
	case pb.KeyProviderCloud_GCP:
		if hasRole || hasAccessKey || !hasAccountKey {
			return nil, "", invalidKeyProvider("a Google Cloud provider takes the key of a service account")
		}
		var key struct {
			ClientEmail string `json:"client_email"`
		}
		err := json.Unmarshal([]byte(req.ServiceAccountKey), &key)
		if err != nil || key.ClientEmail == "" {
			// the error of the decoder can quote the key
			return nil, "", invalidKeyProvider("the service account key is not a JSON key file")
		}
		return &cryptoprov.Credentials{
			GCP: &cryptoprov.GCPCredentials{
				ServiceAccountKey: req.ServiceAccountKey,
			},
		}, key.ClientEmail, nil
	}
	return nil, "", invalidKeyProvider("invalid cloud")
}

// checkLocation checks the region or the key ring of the cloud. The value
// ends in the attributes of a token configuration, where a comma would add
// another one, such as an endpoint that gets the credentials.
func checkLocation(cloud pb.KeyProviderCloud_Enum, cfg *model.KeyProviderConfig) error {
	switch cloud {
	case pb.KeyProviderCloud_AWS:
		if cfg.KeyRing != "" {
			return invalidKeyProvider("an AWS provider has a region, not a key ring")
		}
		if !awsRegionRE.MatchString(cfg.Region) {
			return invalidKeyProvider("invalid region")
		}
	case pb.KeyProviderCloud_GCP:
		if cfg.Region != "" {
			return invalidKeyProvider("a Google Cloud provider has a key ring, not a region")
		}
		if !gcpKeyRingRE.MatchString(cfg.KeyRing) {
			return invalidKeyProvider("invalid key ring: projects/{project}/locations/{location}/keyRings/{ring} is expected")
		}
	default:
		return invalidKeyProvider("invalid cloud")
	}
	return nil
}

// invalidKeyProvider returns an ErrInvalidKeyProvider with the reason
func invalidKeyProvider(format string, args ...any) error {
	return errors.WithMessagef(ErrInvalidKeyProvider, format, args...)
}

// keyURINames returns the manufacturer and the model of the keys of the row
func keyURINames(row *model.KeyProvider) (string, string) {
	manufacturer := awskmscrypto.ProviderName
	if row.Cloud == pb.KeyProviderCloud_GCP {
		manufacturer = gcpkmscrypto.ProviderName
	}
	return manufacturer, orgProviderModelPrefix + idString(row.ID)
}

// tokenConfig returns the configuration of the crypto provider of the row.
// The location is checked again: the row may not be the one that was
// registered.
func (o *OrgKeyProviders) tokenConfig(row *model.KeyProvider) (cryptoprov.TokenConfig, error) {
	cfg, err := row.GetConfig()
	if err != nil {
		return nil, err
	}
	err = checkLocation(row.Cloud, cfg)
	if err != nil {
		return nil, err
	}
	attributes := attrKeyring + cfg.KeyRing
	if row.Cloud == pb.KeyProviderCloud_AWS {
		attributes = attrRegion + cfg.Region
		if o.cfg.AWSEndpoint != "" {
			attributes += attrEndpoint + o.cfg.AWSEndpoint
		}
	}
	manufacturer, mod := keyURINames(row)
	data, err := json.Marshal(map[string]string{
		"Manufacturer": manufacturer,
		"Model":        mod,
		"Attributes":   attributes,
	})
	if err != nil {
		return nil, errors.WithMessage(err, "unable to encode the token configuration")
	}
	return cryptoprov.ParseTokenConfig(tokenConfigName, data)
}

// open returns a crypto provider of the row with the credentials; it makes no
// request
func (o *OrgKeyProviders) open(row *model.KeyProvider, creds *cryptoprov.Credentials) (cryptoprov.Provider, error) {
	cfg, err := o.tokenConfig(row)
	if err != nil {
		return nil, err
	}
	prov, err := o.cfg.Load(cfg, creds)
	if err != nil {
		return nil, errors.WithMessagef(err, "unable to load key provider %s", idString(row.ID))
	}
	return prov, nil
}

// Verify checks the credentials of the row against its cloud account: the AWS
// account is the one of the first verification, a role is assumed with its
// external ID and with no other, one key is listed, and the key of the issuer,
// when there is one, is the one of its certificate. It returns the copy of the
// row to store, with the account. A refusal is ErrKeyProviderAccess with a
// reason for the org; the answer of the cloud is logged.
func (o *OrgKeyProviders) Verify(ctx context.Context, row *model.KeyProvider, issuer *model.Issuer) (*model.KeyProvider, error) {
	err := o.CheckEnabled()
	if err != nil {
		return nil, err
	}
	creds, err := o.credentials(ctx, row)
	if err != nil {
		return nil, err
	}
	ctx, cancel := context.WithTimeout(ctx, verifyTimeout)
	defer cancel()

	refused := func(reason string, err error) (*model.KeyProvider, error) {
		logger.ContextKV(ctx, xlog.WARNING,
			"reason", "key_provider_refused",
			"key_provider_id", idString(row.ID),
			"org_id", idString(row.OrgID),
			"err", err.Error())
		return nil, errors.WithMessage(ErrKeyProviderAccess, reason)
	}
	verified := *row
	if creds.AWS != nil {
		// before the account gets a request: a provider without an issuer
		// has nothing else that tells its account from another one
		cfg, err := row.GetConfig()
		if err != nil {
			return nil, err
		}
		account, err := o.accountOf(ctx, cfg.Region, creds.AWS)
		if err != nil {
			return refused("the account of the access key cannot be read ("+cloudCode(err)+")", err)
		}
		if cfg.Account != "" && cfg.Account != account {
			return refused("the AWS account is not the one of the key provider: register another provider for it",
				errors.Errorf("the account is %s, not %s", account, cfg.Account))
		}
		cfg.Account = account
		err = verified.SetConfig(cfg)
		if err != nil {
			return nil, err
		}
	}
	if creds.AWS != nil && creds.AWS.RoleARN != "" {
		if o.cfg.AWSPrincipal == "" {
			return nil, invalidKeyProvider("the server takes no role: use an access key")
		}
		cfg, err := o.tokenConfig(row)
		if err != nil {
			return nil, err
		}
		result, err := o.checkRole(ctx, cfg, creds.AWS)
		switch result {
		case pb.KeyProviderCheck_Passed:
		case pb.KeyProviderCheck_Open:
			return refused("the trust policy of the role must require the external ID", err)
		case pb.KeyProviderCheck_Denied:
			return refused("the role cannot be assumed: check its ARN and its trust policy", err)
		default:
			return refused("the role could not be checked ("+cloudCode(err)+"): try again", err)
		}
	}
	prov, err := o.open(row, creds)
	if err != nil {
		return nil, err
	}
	defer closeProvider(prov)
	km, ok := prov.(cryptoprov.KeyManager)
	if !ok {
		return nil, errors.Errorf("key provider %s does not list keys", idString(row.ID))
	}
	_, err = km.ListKeys(ctx, &cryptoprov.ListKeysRequest{PageSize: 1})
	if err != nil {
		return refused("the keys of the account cannot be listed ("+cloudCode(err)+")", err)
	}
	if issuer == nil {
		return &verified, nil
	}
	pub, err := issuerPublicKey(issuer)
	if err != nil {
		return nil, err
	}
	signer, err := cryptoprov.NewSignerFrom(ctx, prov, issuer.KeyID)
	if err != nil {
		return refused("the key of issuer "+issuer.Label+" cannot be read ("+cloudCode(err)+")", err)
	}
	if !PublicKeysEqual(signer.Public(), pub) {
		return refused("the key of issuer "+issuer.Label+" is another one in the account",
			errors.New("the public key does not match"))
	}
	return &verified, nil
}

// checkRole asks AWS whether the role is assumed with its external ID and with
// no other. Passed comes without an error, and any other result with the
// cause: Unknown is no answer about the role, such as a timeout.
func (o *OrgKeyProviders) checkRole(ctx context.Context, cfg cryptoprov.TokenConfig, creds *cryptoprov.AWSCredentials) (pb.KeyProviderCheck_Enum, error) {
	err := o.cfg.CheckRole(ctx, cfg, creds)
	switch {
	case err == nil:
		return pb.KeyProviderCheck_Passed, nil
	case errors.Is(err, awskmscrypto.ErrExternalIDNotRequired):
		return pb.KeyProviderCheck_Open, err
	case errors.Is(err, awskmscrypto.ErrRoleDenied):
		return pb.KeyProviderCheck_Denied, err
	}
	return pb.KeyProviderCheck_Unknown, err
}

// issuerPublicKey returns the public key of an issuer: of its certificate, or
// of the request of a Pending one
func issuerPublicKey(m *model.Issuer) (crypto.PublicKey, error) {
	if m.Pem == "" {
		req, err := csr.ParsePEM([]byte(m.CsrPem))
		if err != nil {
			return nil, errors.WithMessagef(err, "invalid request of issuer %s", idString(m.ID))
		}
		return req.PublicKey, nil
	}
	crt, err := certutil.ParseFromPEM([]byte(m.Pem))
	if err != nil {
		return nil, errors.WithMessagef(err, "invalid certificate of issuer %s", idString(m.ID))
	}
	return crt.PublicKey, nil
}

// noCloudCode is the code of an error that is not an answer of the cloud
const noCloudCode = "no answer"

// cloudCode returns the code of the answer of a cloud, which tells the org
// what to fix. The message of the answer is not returned: it can name what is
// of the deployment.
func cloudCode(err error) string {
	var aws interface{ ErrorCode() string }
	if errors.As(err, &aws) && aws.ErrorCode() != "" {
		return aws.ErrorCode()
	}
	var gcp interface{ GRPCStatus() *status.Status }
	if errors.As(err, &gcp) && gcp.GRPCStatus() != nil {
		return gcp.GRPCStatus().Code().String()
	}
	if errors.Is(err, cryptoprov.ErrKeyNotFound) {
		return "not found"
	}
	return noCloudCode
}

// Pb returns the API message of the row, with the trust policy to install on
// a role and the attributes of the URI of a key. It has no secret.
func (o *OrgKeyProviders) Pb(row *model.KeyProvider) (*pb.OrgKeyProvider, error) {
	res, err := row.Pb()
	if err != nil {
		return nil, err
	}
	res.Manufacturer, res.Model = keyURINames(row)
	if o != nil && o.cfg.AWSPrincipal != "" && row.ExternalID != "" {
		res.TrustPolicy, err = trustPolicy(o.cfg.AWSPrincipal, row.ExternalID)
		if err != nil {
			return nil, err
		}
	}
	return res, nil
}

// trustPolicyDocument is the trust policy of an IAM role
type trustPolicyDocument struct {
	Version   string
	Statement []trustPolicyStatement
}

// trustPolicyStatement lets the principal assume the role with the external ID
type trustPolicyStatement struct {
	Effect    string
	Principal map[string]string
	Action    string
	Condition map[string]map[string]string
}

// trustPolicy returns the trust policy of a role that the principal assumes
// with the external ID, and with no other
func trustPolicy(principal, externalID string) (string, error) {
	doc := &trustPolicyDocument{
		Version: "2012-10-17",
		Statement: []trustPolicyStatement{
			{
				Effect: "Allow",
				Principal: map[string]string{
					"AWS": principal,
				},
				Action: "sts:AssumeRole",
				Condition: map[string]map[string]string{
					"StringEquals": {
						"sts:ExternalId": externalID,
					},
				},
			},
		},
	}
	js, err := json.MarshalIndent(doc, "", "  ")
	if err != nil {
		return "", errors.WithMessage(err, "unable to encode the trust policy")
	}
	return string(js), nil
}
