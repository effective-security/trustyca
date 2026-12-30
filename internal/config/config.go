package config

import (
	"time"

	"github.com/effective-security/porto/gserver"
	appinit "github.com/effective-security/porto/pkg/appinit/config"
	"github.com/effective-security/porto/pkg/cache"
	"github.com/effective-security/trustyca/api/client"
	"github.com/effective-security/xlog"
)

const (
	// WFEServerName is the listener of users and API keys: the Web Front
	// End, with the token APIs, the CIS and the CA management
	WFEServerName = "wfe"
	// AdminServerName identifies an optional separate operator listener.
	AdminServerName = "admin"
	// BackendServerName is the listener of the service identities over
	// mTLS: the signing plane (the backend service), the CA of the RA, Admin
	// and the WFE (DESIGN.md section 2.1)
	BackendServerName = "backend"
	// AIAServerName is the plain HTTP listener of the Authority Information
	// Access service: the AIA, CRL and OCSP routes of the issued certificates
	AIAServerName = "aia"

	// EnvironmentProd is the service.environment of a production instance: it
	// refuses the settings of development, such as software issuer keys
	EnvironmentProd = "prod"
	// EnvironmentDev is the service.environment of the deployed development
	// instance
	EnvironmentDev = "dev"
	// EnvironmentLocal is the service.environment of an instance on a
	// developer machine or in the integration test stack: with ClusterLocal
	// it enables the `local` identity provider (Service.IsLocal)
	EnvironmentLocal = "local"

	// ClusterLocal is the service.cluster of an instance on a developer
	// machine or in the integration test stack
	ClusterLocal = "local"
)

// Configuration contains the user configurable data for the service
type Configuration struct {
	// Service specifies the service configuration
	Service Service `json:"service" yaml:"service"`

	// Metrics specifies the metrics pipeline configuration
	Metrics appinit.Metrics `json:"metrics" yaml:"metrics"`

	// LogLevels specifies the log levels per package
	LogLevels []xlog.RepoLogLevel `json:"log_levels" yaml:"log_levels"`

	// Auth specifies the authentication configuration
	Auth Auth `json:"auth" yaml:"auth"`

	// SQL specifies the configuration for SQL provider
	SQL SQL `json:"sql" yaml:"sql"`

	// // AWS specifies the AWS configuration
	// AWS AWS `json:"aws" yaml:"aws"`

	// Cache specifies configuration of the cache.
	Cache Cache `json:"cache" yaml:"cache"`

	// HTTPServers specifies a list of servers that expose HTTP or gRPC
	// services. An identity map lists an identity under one role of a method
	// (tls, jwt, jwt_dpop, aws) and an email in lower case, and has no
	// empty entry in jwt and jwt_dpop: the app does not start otherwise
	// (CheckRoles).
	HTTPServers map[string]*gserver.Config `json:"servers" yaml:"servers"`

	// Tasks specifies array of tasks
	Tasks []Task `json:"tasks" yaml:"tasks"`

	// CryptoProv specifies the configuration for crypto providers
	CryptoProv CryptoProv `json:"crypto_provider" yaml:"crypto_provider"`

	// CA specifies the Certification Authority configuration
	CA CA `json:"ca" yaml:"ca"`

	// AIA specifies the Authority Information Access service configuration
	AIA AIA `json:"aia" yaml:"aia"`

	// Clients specifies the named service clients a process dials other
	// listeners with, one per identity (DESIGN.md section 2.2)
	Clients []client.Config `json:"clients" yaml:"clients"`
}

// Service specifies the basic service info
type Service struct {
	// Name specifies the service name to be used in logs, metrics, etc
	Name string `json:"name,omitempty" yaml:"name,omitempty"`

	// Region specifies the Region / Datacenter where the instance is running
	Region string `json:"region,omitempty" yaml:"region,omitempty"`

	// Environment specifies the environment where the instance is running: prod|stage|dev|local
	Environment string `json:"environment,omitempty" yaml:"environment,omitempty"`

	// ClusterName specifies the cluster name
	ClusterName string `json:"cluster,omitempty" yaml:"cluster,omitempty"`
}

// IsLocal reports whether the instance runs on a developer machine or in the
// integration test stack: environment EnvironmentLocal in cluster
// ClusterLocal. Functionality for development and tests only, such as the
// `local` identity provider, checks it and fails closed in every other
// environment and cluster.
func (s Service) IsLocal() bool {
	return s.Environment == EnvironmentLocal && s.ClusterName == ClusterLocal
}

// Auth specifies the authentication configuration
type Auth struct {
	// RequireInvitations limits non-operator logins to members and pending invitees.
	RequireInvitations bool `json:"require_invitations" yaml:"require_invitations"`

	// AuthURL specifies the login URL
	AuthURL string `json:"auth_url,omitempty" yaml:"auth_url,omitempty"`

	// JWT specifies configuration file for the JWT provider
	JWT string `json:"jwt_provider" yaml:"jwt_provider"`

	// OAuth2Clients specifies configuration file for the OAuth2 Clients
	// provider. The emails and domains of a client may be written in any
	// case: LoadOAuth2Clients takes them to lower case, and refuses two
	// clients that list one entry.
	OAuth2Clients string `json:"oauth2_clients" yaml:"oauth2_clients"`

	// AllowedDomains specifies the email domains whose addresses start a
	// login by email without being a user or an invitee. The identity
	// provider of such an address is the one configured for it in
	// OAuth2Clients, or the one that receives the mail of its domain (MX
	// records). With RequireInvitations the callback still requires a
	// grant or an invitation: an allowed domain alone is not enough. A
	// domain may be written in any case: it is compared in lower case.
	AllowedDomains []string `json:"allowed_domains" yaml:"allowed_domains"`

	// AllowedRedirectDomains specifies the list of allowed redirect URL
	// domains: the whole host of the URL, without a port. The host of a URL
	// may be written in any case. An entry is a host name in lower case, in
	// its xn-- form when it is not ASCII, an IPv4 address, or an IPv6 address
	// in its canonical form without brackets: the app does not start with
	// another one, such as a wildcard or a URL (CheckRedirectDomains).
	AllowedRedirectDomains []string `json:"allowed_redirect_domains" yaml:"allowed_redirect_domains"`

	// RecaptchaSiteKey specifies the reCAPTCHA v3 site key rendered on the
	// login page. When empty, the page does not load reCAPTCHA.
	RecaptchaSiteKey string `json:"recaptcha_site_key,omitempty" yaml:"recaptcha_site_key,omitempty"`
}

// Cache specifies configuration of the cache.
type Cache struct {
	// Provider specifies the default cache provider: redis|memory
	Provider string             `json:"provider" yaml:"provider"`
	Redis    *cache.RedisConfig `json:"redis" yaml:"redis"`
	// Disable specifies the list of cache types to disable:
	// search_org: for Org level search requests on Facets and aggregations
	// stats: for daily stats, sla, summaries and funnels
	Disable map[string]bool `json:"disable" yaml:"disable"`
	// StatsFolder specifies to use files for caching stats instead of Redis
	StatsFolder string `json:"stats_folder" yaml:"stats_folder"`
}

// Task specifies configuration of a single task.
type Task struct {
	// Name specifies the name of the task.
	Name string `json:"name" yaml:"name"`

	// Schedule specifies the schedule of this task.
	Schedule string `json:"schedule" yaml:"schedule"`

	// Args specifies parameters for the task.
	Args []string `json:"args" yaml:"args"`
}

// CryptoProv specifies the configuration of the crypto providers of the
// service itself: the token signing key, when auth.jwt_provider names a key
// of a provider. The keys of the issuers are not here: they are in the key
// providers of the authorities (CA.KeyProviders), which only a process
// with the backend service loads.
type CryptoProv struct {
	// Default specifies the location of the configuration file for default
	// provider; empty loads no provider
	Default string `json:"default,omitempty" yaml:"default,omitempty"`

	// Providers specifies the list of locations of the configuration files
	Providers []string `json:"providers,omitempty" yaml:"providers,omitempty"`

	// PKCS11Manufacturers specifies the vendor names of the PKCS#11 tokens:
	// a token configuration whose manufacturer is one of them loads a
	// PKCS#11 module. An empty name, and the name of a provider that is no
	// token (AWSKMS, GCPKMS, inmem), fail the start. The loaders are of the
	// process: list here the vendors of the tokens of these providers, and
	// do not count on the names of `ca.pkcs11_manufacturers`.
	PKCS11Manufacturers []string `json:"pkcs11_manufacturers,omitempty" yaml:"pkcs11_manufacturers,omitempty"`
}

// KeyProvider specifies a key provider of the authorities: a crypto
// provider that keeps issuer keys, under the name the API and the issuer
// rows use, with the authority types and the orgs it is for
type KeyProvider struct {
	// Name of the provider: the KeyProvider of a request and of an issuer.
	// `inmem` is the name of the software keys: an entry with it fails the
	// start, with or without CA.AllowSoftwareKeys.
	Name string `json:"name" yaml:"name"`

	// Description of the provider, shown to the admins of an org
	Description string `json:"description,omitempty" yaml:"description,omitempty"`

	// Config specifies the location of the token configuration file of the
	// crypto provider
	Config string `json:"config" yaml:"config"`

	// AuthorityTypes lists the authority types whose keys the provider
	// takes: Root, Intermediate, Issuing, Shaken, ShakenDelegated. Empty
	// takes every type.
	AuthorityTypes []string `json:"authority_types,omitempty" yaml:"authority_types,omitempty"`

	// Types is the former name of AuthorityTypes. An entry that still has
	// it fails the start: the loader skips a key it does not know, and a
	// provider without its limit would take the keys of every type.
	Types []string `json:"types,omitempty" yaml:"types,omitempty"`

	// Orgs lists the IDs of the orgs that may use the provider. Empty admits
	// every org.
	Orgs []string `json:"orgs,omitempty" yaml:"orgs,omitempty"`
}

// OrgKeyProviders specifies the key providers the orgs bring
// (RegisterKeyProvider)
type OrgKeyProviders struct {
	// Enabled lets an Owner register the cloud account of the org, and its
	// new issuers use it. Turned off again, the issuers that have their key
	// there still sign, and a provider can be listed and deleted.
	Enabled bool `json:"enabled" yaml:"enabled"`

	// AWSPrincipal is the ARN of the IAM role or user the signing pods run
	// as: the trust policy an org installs on its role names it. Empty takes
	// no role of an org, only access keys. The policies of this principal must
	// have no condition on sts:ExternalId: the service checks that the role of
	// an org refuses another external ID, and a refusal of its own policy
	// would look the same.
	AWSPrincipal string `json:"aws_principal,omitempty" yaml:"aws_principal,omitempty"`

	// AWSEndpoint is the address of a KMS emulator that takes the place of
	// AWS KMS, for development. A prod environment refuses to start with it.
	AWSEndpoint string `json:"aws_endpoint,omitempty" yaml:"aws_endpoint,omitempty"`
}

// CA specifies the Certification Authority configuration
type CA struct {
	// KeyProviders lists the key providers of the authorities, in the order
	// of preference: an issuer that names none gets the first one that
	// admits its org and takes its type. The manufacturer and model of each
	// are different, since a key URI names its provider by them. With
	// AllowSoftwareKeys the software provider `inmem` is added last.
	KeyProviders []KeyProvider `json:"key_providers,omitempty" yaml:"key_providers,omitempty"`

	// OrgKeyProviders specifies the key providers the orgs bring: their own
	// accounts of a cloud key management service. Off by default.
	OrgKeyProviders OrgKeyProviders `json:"org_key_providers" yaml:"org_key_providers"`

	// PKCS11Manufacturers specifies the vendor names of the PKCS#11 tokens
	// of the key providers: a token configuration whose manufacturer is one
	// of them loads a PKCS#11 module. An empty name, and the name of a
	// provider that is no token (AWSKMS, GCPKMS, inmem), fail the start.
	PKCS11Manufacturers []string `json:"pkcs11_manufacturers,omitempty" yaml:"pkcs11_manufacturers,omitempty"`

	// ProfileCatalog specifies the folder of the profile catalog: one YAML
	// profile per file, named after its template. An org copies a template
	// into a profile of its own; a template signs nothing. The folder is
	// read when the issuer registry is built, and a template that does not
	// validate fails the start. Empty is a deployment without a catalog.
	ProfileCatalog string `json:"profile_catalog,omitempty" yaml:"profile_catalog,omitempty"`

	// IssuerURLs specifies the public addresses the certificates of the
	// issuers point at: the URL templates the settings of an issuer may
	// name, and the ones the server offers. Empty configures none: the
	// server offers nothing and accepts every address.
	IssuerURLs IssuerURLs `json:"issuer_urls" yaml:"issuer_urls"`

	// IssuerCacheTTL bounds the staleness of the issuers and profiles the CA
	// keeps in memory: a change made by another instance is visible after
	// the TTL. The default is 5 minutes.
	IssuerCacheTTL time.Duration `json:"issuer_cache_ttl" yaml:"issuer_cache_ttl"`

	// IssuerCacheSize is the number of issuers kept in memory; the least
	// recently used issuer is evicted first. The default is 1000.
	IssuerCacheSize int `json:"issuer_cache_size" yaml:"issuer_cache_size"`

	// Retention specifies how long expired certificates are kept; the
	// cert_status task applies it.
	Retention Retention `json:"retention" yaml:"retention"`

	// AllowSoftwareKeys allows issuer keys that no crypto provider holds:
	// the keys the inmem provider generates and the PEM keys of
	// ImportIssuer, which are stored wrapped by the data protection
	// provider (key_protected). Off by default, so
	// that every issuer key lives in a crypto provider (KMS, HSM); on in
	// development. A prod environment (service.environment) refuses to
	// start with it on.
	AllowSoftwareKeys bool `json:"allow_software_keys" yaml:"allow_software_keys"`
}

// IssuerURLs specifies the public addresses the issuers of the deployment
// put in the certificates they sign, one section per URL template of the
// settings of an issuer (pb.IssuerConfig). They are what GetServerMetadata
// answers and what RegisterIssuer, ImportIssuer and UpdateIssuer enforce,
// so the signing pod reads them; nothing of them is derived from a request
// or from a listener. The instance of an offline tier names the addresses
// of the online one that publishes its certificates and CRLs. A template
// that is no http or https URL fails the start.
type IssuerURLs struct {
	// AIA are the templates of the address of the issuer certificate
	// (AiaURL, AIA caIssuers)
	AIA URLTemplates `json:"aia" yaml:"aia"`
	// OCSP are the templates of the address of the OCSP responder
	// (OcspURL)
	OCSP URLTemplates `json:"ocsp" yaml:"ocsp"`
	// CRL are the templates of the CRL distribution point (CrlURL)
	CRL URLTemplates `json:"crl" yaml:"crl"`
}

// URLTemplates specifies the URL templates of one public address of the
// issuers. A template names the issuer with `:ISSUER_ID`, which the CA
// replaces with the Subject Key Identifier of the issuer; write it so, since
// the configuration loader expands `${ISSUER_ID}` as an environment
// variable.
type URLTemplates struct {
	// Default is the template the server offers first; empty offers none.
	// The server never applies it: an issuer whose settings have no address
	// puts none in its certificates. With Allowed it is one of them.
	Default string `json:"default,omitempty" yaml:"default,omitempty"`
	// Allowed lists the templates the settings of an issuer may name. Empty
	// accepts any template, as a deployment without the section does; an
	// empty address is always accepted. An issuer registered before the list
	// keeps its address until its settings name another.
	Allowed []string `json:"allowed,omitempty" yaml:"allowed,omitempty"`
}

// AIA specifies the Authority Information Access service configuration:
// the public, read-only service over plain HTTP that serves the issuer
// certificates, CRLs and OCSP responses the issued certificates point at.
// It holds no keys: OCSP requests are forwarded to the backend service, in
// process when it runs in the same process, else with the `aia` service
// client (`clients`, `server_url.backend`).
type AIA struct {
	// OcspCacheSize is the number of OCSP responses kept in memory, keyed by
	// the hash of the request and served until the NextUpdate of the
	// response; the least recently used response is evicted first. The
	// default is 10000.
	OcspCacheSize int `json:"ocsp_cache_size" yaml:"ocsp_cache_size"`
}

// Retention specifies the retention of expired certificates
type Retention struct {
	// ExpiredAfter is how long after the end of its validity a certificate
	// and its revocation are deleted. Zero keeps expired certificates
	// forever.
	ExpiredAfter time.Duration `json:"expired_after" yaml:"expired_after"`
}
