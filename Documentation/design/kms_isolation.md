# Key provider isolation

**Status:** proposed 2026-12-27, for review. [PLAN.md](../PLAN.md) phases 22 to
24 build what is proposed here. [authorities.md](authorities.md) section 6
stays the description of the key providers as they run; a phase rewrites what
it makes wrong there, in the same change.

It answers three questions: what keeps the keys of one org from another, what
the API tells a console about the key providers of a deployment, and what
`xpki` has to change for it.

## 1. Why

Found while the `Register provider` flow of the console was tested against
the local stack:

1. **The answer on the providers does not say what they are.**
   `GetKeyProviders` returns a `Kind` (KMS, PKCS#11, software), so AWS KMS
   and Google Cloud KMS look the same, and `Types`, which does not say types
   of what.
2. **The console guesses.** Nothing tells it which clouds the deployment
   takes from an org and with which credentials, so it asks the user to
   choose between AWS and Google and shows an access key and its secret as
   required. In the dev configuration that is all the server admits: without
   `ca.org_key_providers.aws_principal` a role is refused, and the console
   hides the form of a role without a word.
3. **No PKCS#11 provider to see.** `ca.pkcs11_manufacturers` lists
   `SoftHSM`, but no entry of `ca.key_providers` is a token.
   `docker-compose.trustyca.yml` has a `softhsm` service whose comment names
   a script that only `xpki` had, and the Makefile has no target for it.
4. **The isolation of the keys is spread over two documents and the code.**
   A first draft compared AWS KMS and Google Cloud KMS and proposed a
   `KeyStore` of an org. Most of it is built under other names (authorities.md
   section 6.3); what is not built had no decision.

**Goals**

- One place that says, for each way an org keeps its keys, what the cloud
  enforces and what only the service enforces.
- An API from which a console offers what the deployment takes, and nothing
  else.
- A PKCS#11 provider in the local stack and in the container suite.
- The work in `xpki` named and ordered before the work here.

**Not goals**

- A new table. The `KeyStore` of the draft is `key_provider`.
- A provider of an org without credentials of its own (section 5.3), a
  signing workload per org (section 5.4) and a token that an org registers
  (section 5.5). Each has its reasons and a ROADMAP item.

## 2. What is built

Checked in the code on 2026-12-27, with `xpki` v2.1.350.

| Mechanism | Where | What it gives |
| --------- | ----- | ------------- |
| The keys of the authorities apart from those of the service | `crypto_provider` and `ca.key_providers`, `server/appcontainer` | A web pod loads no key provider of the authorities |
| A provider limited by authority type and by org | `types` and `orgs` of an entry, `ca.KeyProvider.Admits` | A provider that does not admit the org or the type is answered as one that does not exist |
| The label of a key has its scope | `trustyca/{org}/{project}/{label}`, `Keys.scopedKey` | An import of a key of another scope is refused, by the label the provider reports and not by what the URI says |
| The row selects the provider of an org | `issuer.key_provider_id`, `Keys.orgProviderOf`, `cryptoprov.NewSignerFrom` | A key URI never reaches the provider of another org |
| Credentials that are not those of the pod | `cryptoprov.LoadProviderWithCredentials` | A provider of an org is never loaded with the identity of the pod alone |
| The external ID of a role, checked when it is verified and again by a task | `awskmscrypto.CheckRoleExternalID`, `key_provider_check` | A role that anyone who knows its ARN could use gets no new issuer |
| Stored credentials bound to their row | `wrappedCredentials` in `internal/ca/orgproviders.go` | The credentials of one org, copied to the row of another, are refused |
| The account of a provider does not change | The account of the first verification, the key of the newest issuer compared with its certificate | New credentials of another account are refused |

## 3. Threats

What each threat meets today, for the two ways a key is kept (section 5).

| | Threat | A provider of the deployment | The account of a customer |
| - | ------ | ---------------------------- | ------------------------- |
| T1 | A defect of the service selects the key of another org | Only the checks of the service: the row of the issuer and the scope in the label. The identity of the pod may use every key of the provider | The cloud refuses: the session of one org has no right in the account of another |
| T2 | A caller writes the URI of a key (`ImportIssuer`) | The URI names a provider of the deployment; the label that the provider reports decides | The key is loaded from the provider of the row, and a URI that names another one is refused before any request |
| T3 | A web pod is taken over | It has no key provider. It has the data protection key and can ask the signing pod for every method its role reaches (ROADMAP RM-008) | The same, and it can unwrap a stored access key. A role has nothing to unwrap |
| T4 | A signing pod is taken over | Every key of every provider it loaded | Every org whose role trusts the principal of the pod, and every stored key |
| T5 | An org names what is not its own | Does not apply: the operator writes the configuration | The external ID, the check that repeats, the account that does not change, no endpoint from a request |
| T6 | The reference of a key comes to name another key | Section 7 | Section 7 |
| T7 | The operator of the deployment | Not defended: the operator runs the pods | The org ends the access in its account and reads its own audit log |

A cloud KMS keeps a private key from being read. It does not keep a pod that
may sign from signing the wrong thing. T4 is met by no mode that shares the
signing pod; only a signing workload per org limits it (section 5.4).

## 4. The two clouds

| | AWS KMS | Google Cloud KMS | What `xpki` uses |
| - | ------- | ---------------- | ---------------- |
| Boundary of administration | Account | Project | The credentials decide |
| Place | Region | Location | `Region=`, or the location in the key ring |
| Group of keys | None: aliases and tags | Key ring | `Keyring=` is required for Google; AWS has the whole region of the account |
| Key | Key, by ID or ARN | CryptoKey with versions | The ID of the key; for Google `K/cryptoKeyVersions/N` |
| Name a person reads | Alias, which can be moved | The name of the CryptoKey | The label of a key: an alias and the description on AWS, a label on Google |
| Rights | IAM, key policy, grants | IAM on project, key ring or key | Not managed by `xpki` |
| Rights for a group | By tag (ABAC) | On the key ring | No request is limited to a tag or a prefix |
| Identity for a tenant | A role, assumed with an external ID | A service account, impersonated | `Credentials` (credentials.md of `xpki`) |
| Audit | CloudTrail | Cloud Audit Logs | The identity of the session is what the log names |

Google has a container for the keys of one org; AWS has to be given one by
policy. That difference matters only for the mode of section 5.3, where
several orgs share an account.

## 5. Where an org keeps its keys

### 5.1 A provider of the deployment

Built: authorities.md section 6.2. The operator configures the provider and
the pod signs in as itself. The orgs are kept apart by the service (T1). The
operator can narrow it:

- A provider for each tier, in accounts or key rings of their own, as the dev
  configuration does with `issuing` and `root`.
- A provider for one org (`orgs`), in an account that only this entry uses.
  This is also how an org gets an HSM (section 5.5).

### 5.2 The account of a customer

Built: authorities.md section 6.3. The org brings its own account, and the
cloud enforces the boundary for each session. The forms, in the order a
console offers them:

| Cloud | Form | Stored | Offered when |
| ----- | ---- | ------ | ------------ |
| AWS KMS | A role with the external ID of the provider | The ARN, no secret | The operator configured `aws_principal` |
| AWS KMS | An access key of an IAM user | The key, wrapped | Always |
| Google Cloud KMS | The key of a service account | The key, wrapped | Always |

A role is the form to prefer: the org keeps the trust and can end it, and the
service stores no secret. A registration with a role sends no credentials at
all: the answer has the external ID and the trust policy, and
`UpdateKeyProvider` sets the ARN later. So the access key and its secret are
optional in the API, and required only by the form that uses them. Section 6
makes the console show it that way.

### 5.3 Managed for an org, in the account of the deployment

Not built: ROADMAP RM-019. The deployment has one account, and each org gets
a part of it with an identity of its own: on Google a key ring and a service
account for the org, on AWS a role for the org whose policy admits the keys
with its tag. The pod signs in as itself and takes the identity of the org
for each provider, so T1 is met by the cloud, as in section 5.2, and the org
needs no account.

Three rules would hold, and they are why it is not a small step:

- **The server derives the place and the identity from the org**, from a
  template of the operator. A request never names a key ring, a role or a
  region together with the identity of the pod: an org could name those of
  another, and nothing like an external ID would stop it.
- **`xpki` confines an AWS provider** to an alias prefix and to tags it
  requires, on every request. Today a provider reaches every key its
  credentials may use.
- **Another identity makes the keys and grants the rights.** A pod that may
  tag a key or change a policy can change what it is allowed to do.

### 5.4 A signing workload for an org

Not built: ROADMAP RM-020. A signing pod for one org, with the identity of
that org as its only one, is the answer to T4. The signing plane is already
apart from the web pods (DESIGN.md section 2.1), so this is a second backend
and a locator that finds the backend of an org. It is worth what it costs
only when that backend checks the tenant and the profile of a request itself:
otherwise a web pod that was taken over asks it for any certificate.

### 5.5 PKCS#11

A module is a library loaded into the pod, so an org never names one. An HSM
of an org is an entry of `ca.key_providers` that the operator limits with
`orgs`, and the vendor name of its token configuration is listed in
`ca.pkcs11_manufacturers`. Section 6 shows such an entry to the org with its
manufacturer, and section 9 gives the local stack one.

A token that an org registers itself, by a label and a PIN on a module the
operator declared, is postponed (K2, ROADMAP RM-021). Open: where the PIN is
kept and who may replace it, what one login per token means for a pod that
serves many orgs, and how a token is shown to belong to the org that names
it.

### 5.6 Compared

| | 5.1 Deployment | 5.2 Customer account | 5.3 Managed | 5.4 Workload per org |
| - | -------------- | -------------------- | ----------- | -------------------- |
| Status | Built | Built | RM-019 | RM-020 |
| The org needs an account | No | Yes | No | Either |
| T1, the wrong key | The service | The cloud | The cloud | The cloud |
| T4, the signing pod | Every org | Every org that trusts the pod | Every org | One org |
| The org can end the access | No | Yes | No | In its own account |
| Whose audit log names the use | The deployment | The org | The deployment, by the identity of the org | Either |

## 6. What the API tells

### 6.1 The providers an issuer can use

```proto
message KeyProvider {
    string Name = 1;
    string Description = 2;
    // Kind of the provider: a cloud service, a PKCS#11 token, or software
    KeyProviderKind.Enum Kind = 3;
    // AuthorityTypes lists the authority types whose keys the provider
    // takes; empty when it takes every type. It was Types.
    repeated AuthorityType.Enum AuthorityTypes = 4;
    string ID = 5;
    // Manufacturer names what holds the keys: AWSKMS, GCPKMS, inmem, or the
    // vendor name of a PKCS#11 token, such as SoftHSM
    string Manufacturer = 6;
}
```

- `Types` becomes `AuthorityTypes` in every message of a key provider
  (`KeyProvider`, `OrgKeyProvider`, the requests of `pb.CA` and
  `privpb.Backend`), and `types` becomes `authority_types` in an entry of
  `ca.key_providers`. Nothing is deployed, so the names change and no old
  one is kept. The flag `--type` of the CLIs stays. The loader of the
  configuration skips a key that it does not know, so an entry that still has
  `types` fails the start and the dry run: its provider would take the keys
  of every type. The column `key_provider.types` and its model keep their
  name, which is not of the API.
- `Manufacturer` is `cryptoprov.Provider.Manufacturer()`. `Kind` stays: it
  is what a console groups by, and it does not depend on a vendor.
  `OrgKeyProvider` has the manufacturer already.
- The model, the region and the rest of a token configuration are still not
  returned. The model is a name the operator chose, and the region of an HSM
  or of an account of the deployment is its own business.

### 6.2 What an org can register

```proto
message OrgKeyProvidersMetadata {
    bool Enabled = 1;
    reserved 2;
    reserved "AWSRole";
    // Providers lists what an org can register, in the order to offer;
    // empty when Enabled is false
    repeated OrgKeyProviderOption Providers = 3;
}

// OrgKeyProviderOption is one cloud key management service that the
// deployment takes from an org
message OrgKeyProviderOption {
    KeyProviderCloud.Enum Cloud = 1;
    // Manufacturer of the providers of this cloud, as KeyProvider has it
    string Manufacturer = 2;
    // Forms lists the credentials the deployment takes, the one to prefer
    // first
    repeated KeyProviderCredentialForm.Enum Forms = 3;
}

message KeyProviderCredentialForm {
    enum Enum {
        Unknown = 0;
        // Role is an AWS role with the external ID of the provider
        Role = 1;
        // AccessKey is the access key of an AWS IAM user
        AccessKey = 2;
        // ServiceAccountKey is the key of a Google Cloud service account
        ServiceAccountKey = 3;
    }
}
```

- The list is the build and the configuration, the same for every org: a
  cloud whose provider the binary was built without
  (`loader.Providers` of `xpki`) is not listed, and `Role` is listed only
  with an `aws_principal`.
- The forms are those of section 5.2, which is what this service admits.
  `xpki` takes more (a session token, an impersonated account), and
  authorities.md section 6.3 says why they are refused here.
- `AWSRole` goes: it is `Role` in the forms of AWS.
- A provider of a cloud that is not listed, since the build has no provider
  of it, is refused when it is registered: nothing could verify it.

Built on 2026-12-28 (PLAN.md phase 22), with sections 6.1 and the vendor
names of section 8: `KeyProvider.Manufacturer`, `orgProviderOptions` of
`internal/ca`, and `registerPKCS11` of the container.

### 6.3 The console

Built in `trustyca-ui` on 2026-12-29 (PLAN.md phase 22, step 8):

- The list of the providers shows the manufacturer and the authority types.
- The registration offers the entries of `Providers` by name, and for each
  the forms in their order. The fields of a form are required only while that
  form is chosen.
- A form the deployment does not take is shown as not available, with the
  reason, and not left out: an Owner who expects a role learns that the
  operator has to configure it.
- No registration of a PKCS#11 token. The providers of the deployment that
  are tokens are in the list of the first point.

## 7. The reference of a key

`issuer.key_id` has the URI of the key and `issuer.key_provider_id` the row
of the provider. What the URI names depends on who wrote it:

| Key | AWS KMS | Google Cloud KMS |
| --- | ------- | ---------------- |
| Made by the service | The ID of the key, which never names another key | `K/cryptoKeyVersions/N`, one version |
| Imported, as the caller wrote the URI | A key ID, an ARN, or an alias, which can be moved to another key | A version, or `K` alone, which is the newest enabled version at each load |
| Imported, as the row has it since 2026-12-29 | The ID of the key, or its ARN where the caller wrote it or wrote the ARN of an alias of a key of another account: both name one key, and a key of another account is reached by its ARN only | `K/cryptoKeyVersions/N`, the version that the name gave at the import |

A reference that can move is T6. The key is compared with the certificate
when an issuer is imported and when the credentials of a provider are
verified. A later load is not: the build of an issuer in the registry gives
the signer and the certificate to `authority.CreateIssuer`, which compares
nothing. A run on 2026-12-28, with the row of an issuer changed to the key of
another one, showed what follows from it:

- The issuer is built, with no error.
- A certificate is not signed: `x509.CreateCertificate` compares the key with
  the certificate of the issuer and refuses, at each request.
- A CRL is signed, stored and counted as the next CRL of the issuer, and its
  signature does not verify with the certificate of the issuer. Nothing on
  that path compares the keys. An OCSP response was not run; it is signed the
  same way.

Proposed:

- **An import stores the reference the provider reports**, not the one the
  caller wrote: the ID of the key on AWS, the version on Google
  (`IdentifyKey` and `ExportKey` of the provider). Built on 2026-12-29
  (`reportedKey`): the key is loaded by the URI of the caller and identified
  (`IdentifyKey`), then described where the provider describes its keys
  (`KeyInfo`), since AWS KMS identifies the signer of an alias by the alias.
  A key that was loaded by its full name, the ARN of the key, keeps it, and
  a key that the provider does not have under its ID, which the ARN of an
  alias of another account gives, gets the full name of its description.
  The row gets the URI that the provider exports for that ID (`ExportKey`),
  the form it has for a key that the service made, with nothing else that the
  caller wrote. The scope of the key and its match with the certificate are
  checked on the key that this URI gives, loaded by it: a name that moves
  while it is resolved is checked as what would be stored. A row that was
  stored before keeps what the caller wrote, and the check of the build
  covers it.
- **Every build of an issuer compares the public key of its signer with its
  certificate** and refuses to sign otherwise. The certificate is the pin, so
  no column is added: the hash of the public key that the draft asked for is
  what `issuer.skid` and the certificate already hold. Built on 2026-12-28
  (`createIssuer`, `ErrKeyNotOfCertificate`): the issuer is not built and not
  kept, so it signs again, with no invalidation, once the reference names its
  key. An issuer that is in memory when its reference moves keeps the signer
  it was built with until it leaves memory.
- **The CRL publisher verifies a CRL with the certificate of its issuer
  before it stores it.** A signer that signs by its reference signs with
  another key once the reference gives one, and the issuer in memory is not
  built again. The standard library checks a signature with the public key
  that the signer has, which is the certificate only as long as the signer
  keeps the key it was loaded with. Built on 2026-12-29
  (`checkCrlSignature`, `ErrKeyNotOfCertificate`): the CRL is not stored and
  the number of the issuer stays, and the next CRL is published once the
  reference gives the key again.
- A PKCS#11 key is named by its ID on the token of the provider. The label of
  an object is not a reference.

## 8. What `xpki` has and what it changes

Loading the providers of several orgs needs nothing new. Since v2.1.349
`xpki` loads a provider with given credentials and never with the identity
of the process alone (`LoadProviderWithCredentials`), loads a key from a
given provider (`NewSignerFrom`, `LoadPrivateKeyFrom`), and keeps providers
that only an ID of the application finds (`Crypto.AddWithID`). This service
keeps the loaded providers itself, by the ID of their row
(`ca.OrgKeyProviders`).

The registry of the loaders is another thing: a map from a manufacturer name
to the function that builds a provider, one for the process.

| Approach | Trade-off | |
| -------- | --------- | - |
| One registry of the process, as today | A loader is code that the binary has or has not. Two settings that list PKCS#11 vendors write to one map, and a test has to remove what it registered | Kept as the default |
| A registry for each org | A registry holds no state of a tenant: every org would get the same loaders. What differs by org is the provider and its credentials, which are instances already | No |
| A registry as a value, with the one of the process as its default | The package functions stay as they are. A test, or a setting, can have a registry of its own | Done in `xpki` v2.1.359 (`cryptoprov.Registry`); nothing here waits for it |

`xpki` v2.1.359 has what was asked of it, and this module builds with it
since 2026-12-28:

- **The registry as a value.** `cryptoprov.NewRegistry` returns a copy of the
  registry of the process, and `loader.RegisterPKCS11With` and
  `loader.FromConfigWith` work on such a copy. `Register` refuses a nil
  loader. This service stays on the registry of the process:
  `loader.RegisterPKCS11` takes a name that is registered already, which is
  all that its two settings of vendor names need. A test that wants a loader
  of its own under a name can take a registry.
- **The SoftHSM fixture.** `hsm-tool softhsm install` took the place of the
  script. It installs softhsm2pqc from an image or a release tarball into a
  folder, creates a token and writes its configuration, and it refuses a
  folder that has a token unless it is forced. Phase 23 runs it.

Open there, and nothing here waits for it:

- **CR4**, the confirmation of the credential forms against the real clouds.
  The role comes first, since it is the form a console offers first.
- Its ROADMAP.md item 18: a provider confined to a part of an account, for
  section 5.3 only.

## 9. The local stack and the tests

Phase 23, built on 2026-12-29.

- `make hsmconfig` installs SoftHSM from the image of the `softhsm` service
  and makes a token, with `hsm-tool softhsm install`. `make tools` installs
  the tool in the `xpki` version of `go.mod`, not the latest one. The
  module, the token and its configuration go to a folder of the user, never
  to the repository or to `/tmp`: they hold a PIN and a library that gets
  loaded.
- A provider `hsm` of `ca.key_providers` for the roots and the L1 CAs, in a
  configuration file of its own that is merged with `--cfg-override`. A
  provider that does not load stops the start, and the fixture needs Docker,
  x86-64 Linux and glibc 2.38: the dev configuration itself must start
  without it.
- The service is started with `SOFTHSM2_CONF` of the fixture.
- The container suite gives the signing pod of the offline instance the
  module and a token through a volume, and keeps the root and the L1 CA
  there. Its setup installs them with the tool on the host, and the pod
  mounts the folder at the same path, since the configuration of the token
  has absolute paths. The folder is one of the user for the suite
  (`~/.trustyca-ci/softhsm`) and not one in the checkout: the tool refuses a
  folder that other users can replace, and a checkout is writable by its
  group under the usual umask of 002. The tool makes the files for the user
  of the host only, so the suite opens this throw-away token to the user of
  the container.
- A test of `internal/ca` makes, signs with, imports and destroys a key on
  the token. It is skipped without the fixture and required in CI: the
  workflow sets `TRUSTYCA_INTEGRATION=required`, with which a fixture that
  is missing fails a test.

## 10. Decisions

Taken with Denis on 2026-12-27:

| ID | Decision |
| -- | -------- |
| K1 | "Credentials are optional" means the form of the console: a role is offered first, and an access key with its secret stays a choice. An operator is expected to configure a trusted role. No provider of an org is loaded with the identity of the pod alone |
| K2 | A token of an HSM that an org registers with a PIN is postponed until there is a clear answer (section 5.5) |

Proposed, to confirm at the review. O1, O2 and O3 are built as proposed
(phase 22), and O6 with step 3 of phase 24:

| ID | Question | Proposal |
| -- | -------- | -------- |
| O1 | `types` of an entry of `ca.key_providers` | Renamed to `authority_types` with the API |
| O2 | What `KeyProvider` tells besides the kind | The manufacturer only; no model, no region |
| O3 | `OrgKeyProvidersMetadata.AWSRole` | Replaced by the forms of `Providers` |
| O4 | A registry of loaders for each org | No; a registry as a value in `xpki`, as a cleanup (there since v2.1.359) |
| O5 | The `hsm` provider of the dev configuration | In an override file, so that the stack starts without the fixture |
| O6 | A key whose public key is not the one of the certificate | The issuer is not built and nothing is signed; no other key is tried |
| O7 | Sections 5.3 and 5.4 | ROADMAP items, no phase |

## 11. Phases

[PLAN.md](../PLAN.md) has them:

| Phase | Content |
| ----- | ------- |
| 22 | The vocabulary of the key providers and what an org can register (section 6) |
| 23 | SoftHSM in the local stack and in the container suite (section 9) |
| 24 | The reference of a key and its check (section 7) |

Then the console, in `trustyca-ui` (section 6.3).
