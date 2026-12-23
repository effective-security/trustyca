```bash
Usage: trustyca <command> [flags]

CLI tool for trustyca service

Flags:
  -h, --help                 Show context-sensitive help.
  -s, --server=STRING        Address of the remote server to connect. Use
                             TRUSTYCA_SERVER environment to override
  -D, --debug                Enable debug mode
      --o=STRING             Print output format: json|yaml
      --cfg="~/.config/trustyca/config.yaml"
                             Configuration file
      --storage=STRING       flag specifies to override default location:
                             ~/.trustyca. Use TRUSTYCA_STORAGE environment to
                             override
  -H, --http                 Use HTTP client
      --timeout=6            Connection timeout
  -r, --trusted-ca=STRING    Trusted CA store for server TLS

Commands:
  auth providers                  print ID providers
  auth login                      login to the server
  auth ui                         login to the server via its web login page
  auth claims                     print OAuth token claims
  auth usertoken                  print user token
  auth revoke                     revoke user token
  auth org                        select the org for the session and store the
                                  new token
  auth allowed                    print allowed methods
  auth scope                      print the caller scope and method access rules
  caller                          print caller info
  caller-ping                     ping caller info for duration with intervals
  member list                     List members of the selected org
  member add                      Grant an org-wide role
  member delete                   Remove an org-wide grant
  member change                   Change the org-wide role of a member
  member delete-invite            Delete an org-wide invite
  org create                      create a new org
  org update                      update the selected org
  org delete                      delete the selected org
  org list                        list orgs the user can select
  org get                         get the selected org
  org access                      print the user's access to the selected org
  server                          print remote server status
  project create                  create a new project
  project update                  update a project
  project delete                  delete a project
  project list                    list accessible projects
  project get                     get a project by ID or alias
  project member list             list project grants and invites
  project member add              grant a project role
  project member delete           remove a project grant
  project member change           change the project role of a member
  project member delete-invite    delete a project invite
  api-key create                  create an API key; the secret is shown once
  api-key list                    list API keys
  api-key delete                  delete an API key
  event list                      list the audit events of the selected org,
                                  newest first
  cert get                        get a certificate by ID, key identifier,
                                  thumbprint or issuer and serial
  cert status                     get the revocation status of a certificate
  issuer get                      get the certificate chain and URLs of an
                                  issuer by key identifier
  crl get                         get the current CRL of an issuer by key
                                  identifier
  root list                       list the trust anchors of an org
  ca issuer list                  list the issuers of the selected org
  ca issuer get                   get an issuer of the selected org by ID,
                                  label or key identifier
  ca issuer register              create an issuer: a self-signed root,
                                  one signed by a parent, or a pending one with
                                  a CSR
  ca issuer import                import an issuer from its certificate and key
  ca issuer request               write the certificate request of a pending
                                  issuer to a file, for the tier that signs it
  ca issuer sign                  sign the certificate request of a subordinate
                                  CA of another tier with a CA profile of an
                                  issuer
  ca issuer activate              activate a pending issuer with the certificate
                                  another tier signed for it
  ca issuer delete                remove a pending issuer and destroy its key,
                                  or remove an upstream CA no issuer of the org
                                  is under
  ca issuer archive               archive an active issuer: it signs nothing new
                                  but still serves CRL and OCSP
  ca issuer destroy               destroy the key of an archived issuer
  ca ceremony list                list the ceremonies of the selected org,
                                  newest first
  ca ceremony get                 get a ceremony with its frozen request,
                                  its preview and its approvals
  ca ceremony approve             approve the request of a ceremony, by the
                                  digest you compared
  ca ceremony reject              reject a pending ceremony: it ends, whatever
                                  approvals it had
  ca ceremony cancel              withdraw a ceremony that still waits
  ca ceremony execute             run the request of an approved ceremony
  ca policy get                   get the approval policy that applies to the
                                  selected org, or to a project
  ca policy set                   set the number of approvals an operation on an
                                  authority requires
  ca providers                    list the key providers the selected org can
                                  keep the keys of its issuers in
  ca provider register            register a key provider: an AWS KMS or a
                                  Google Cloud KMS account of the org
  ca provider verify              check the credentials of a key provider
                                  against its account and make it active
  ca provider update              replace the credentials of a key provider
  ca provider delete              remove a key provider that no issuer has its
                                  key in
  ca provider list                list the key providers of the org
  ca metadata                     print the server metadata: the URL templates
                                  the server offers and accepts for the AIA,
                                  OCSP and CRL addresses of an issuer
  ca profile list                 list the profiles of the selected org
  ca profile get                  get a profile of the selected org by ID or
                                  label
  ca profile templates            list the templates of the profile catalog of
                                  the server
  ca profile register             create or replace a profile of the selected
                                  org from a YAML file, or from a template of
                                  the catalog
  ca profile delete               delete a profile of the selected org
  ca root register                register a self-signed CA certificate as a
                                  trust anchor of the selected org
  ca cert list                    list the certificates of the selected org
  ca cert sign                    sign a certificate request with a profile of
                                  the selected org
  ca cert revoke                  revoke a certificate of the selected org
  ca crl get                      get the current CRL of an issuer of the
                                  selected org, and write it for another tier
  ca crl publish                  publish the CRL of an issuer, or the due CRLs
                                  of the issuers in scope
  ca crl import                   import the CRL of an upstream CA of the
                                  selected org, signed by the tier that has its
                                  key
  ca summary                      the counts of the issuers, certificates and
                                  CRLs of the selected org
  version                         print remote server version

Run "trustyca <command> --help" for more information on a command.
```
