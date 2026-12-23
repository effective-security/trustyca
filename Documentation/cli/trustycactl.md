```bash
Usage: trustycactl <command> [flags]

CTL tool for trustyca service

Flags:
  -h, --help                 Show context-sensitive help.
  -s, --server=STRING        Address of the remote server to connect. Use
                             TRUSTYCA_SERVER environment to override
  -D, --debug                Enable debug mode
      --o=STRING             Print output format: json|yaml
      --cfg="~/.config/trustyca/config.yaml"
                             Configuration file
      --storage=STRING       flag specifies to override default location:
                             ~/.config/trustyca. Use TRUSTYCA_STORAGE
                             environment to override
  -H, --http                 Use HTTP client
      --timeout=6            Connection timeout
  -c, --cert=STRING          Client certificate file for mTLS
  -k, --cert-key=STRING      Client certificate key for mTLS
  -r, --trusted-ca=STRING    Trusted CA store for server TLS

Commands:
  version                 print remote server version
  server                  print remote server status
  caller                  print caller info
  caller-ping             ping caller info for duration with intervals
  auth providers          print ID providers
  auth login              login to the server
  auth ui                 login to the server via its web login page
  auth claims             print OAuth token claims
  auth usertoken          print user token
  auth revoke             revoke user token
  auth org                select the org for the session and store the new token
  auth allowed            print allowed methods
  auth scope              print the caller scope and method access rules
  dpop-key gen            generate new key
  dpop-key list           list keys
  org list                list orgs
  project list            list projects
  ca issuer list          list the issuers of every org, or of an org
  ca issuer get           get an issuer of an org by ID, label or key identifier
  ca issuer register      create an issuer: a self-signed root, one signed by a
                          parent, or a pending one with a CSR
  ca issuer import        import an issuer from its certificate and key
  ca issuer request       write the certificate request of a pending issuer to a
                          file, for the tier that signs it
  ca issuer sign          sign the certificate request of a subordinate CA of
                          another tier with a CA profile of an issuer
  ca issuer activate      activate a pending issuer with the certificate another
                          tier signed for it
  ca issuer delete        remove a pending issuer and destroy its key, or remove
                          an upstream CA no issuer of the org is under
  ca issuer archive       archive an active issuer: it signs nothing new but
                          still serves CRL and OCSP
  ca issuer destroy       destroy the key of an archived issuer
  ca ceremony list        list ceremonies across orgs, newest first
  ca ceremony get         get a ceremony with its frozen request, its preview
                          and its approvals
  ca ceremony approve     approve the request of a ceremony, by the digest you
                          compared
  ca ceremony reject      reject a pending ceremony: it ends, whatever approvals
                          it had
  ca ceremony cancel      withdraw a ceremony that still waits
  ca ceremony execute     run the request of an approved ceremony
  ca policy get           get the approval policy that applies to an org,
                          or to a project
  ca policy set           set the number of approvals an operation on an
                          authority requires
  ca providers            list the available key providers, optionally filtered
                          by org
  ca provider register    register a key provider: an AWS KMS or a Google Cloud
                          KMS account of the org
  ca provider verify      check the credentials of a key provider against its
                          account and make it active
  ca provider update      replace the credentials of a key provider
  ca provider delete      remove a key provider that no issuer has its key in
  ca provider list        list the key providers of the org
  ca metadata             print the server metadata: the URL templates the
                          server offers and accepts for the AIA, OCSP and CRL
                          addresses of an issuer
  ca profile list         list profiles across orgs
  ca profile get          get a profile of an org by ID or label
  ca profile templates    list the templates of the profile catalog of the
                          server
  ca profile register     create or replace a profile of an org from a YAML
                          file, or from a template of the catalog
  ca profile delete       delete a profile of an org
  ca root list            list trust anchors across orgs
  ca root register        register a self-signed CA certificate as a trust
                          anchor of an org
  ca cert list            list the certificates of every org, or of an org
  ca cert get             get a certificate of an org by ID, key identifier,
                          thumbprint or issuer and serial
  ca cert revoke          revoke a certificate of an org
  ca crl get              get the current CRL of an issuer
  ca crl publish          publish the CRL of an issuer, or the due CRLs of the
                          issuers in scope
  ca crl import           import the CRL of an upstream CA of an org, signed by
                          the tier that has its key
  ca summary              the counts of the issuers, certificates and CRLs of an
                          org

Run "trustycactl <command> --help" for more information on a command.
```
