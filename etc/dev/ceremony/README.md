# The development authority

An authority is a hierarchy of an org: a root, an L1 CA that signs CA
certificates only, and the issuing CAs that sign the certificates of the
orgs. It is apart from the infrastructure PKI of the service itself
(`etc/dev/infra`, made by `.project/gen_certs.sh`), which secures the
listeners, Redis and PostgreSQL and signs nothing for a tenant.

A deployment starts with no issuer. Each tier has its own key, in its own
provider, and a CA gets its certificate from the tier above in three steps
with files between them: a request, a signature, an activation
([authorities.md](../../../Documentation/design/authorities.md), section 4).
The folder has the two ways to make the three tiers. They meet at the same
files: the certificate request of a CA, and its certificate with the chain
and the root.

| Tier | Signs | Provider (`ca.key_providers`) | In production |
| ---- | ----- | ----------------------------- | ------------- |
| Root | L1 CAs, its CRL | `root` (the emulator `kms2`) | An HSM on a machine without a network; every use is a ceremony |
| L1 CA | Issuing CAs, its CRL | `root` (the emulator `kms2`) | Offline too, on an HSM of its own |
| Issuing CA | End-entity certificates, its CRL, its OCSP responder | `issuing` (the emulator `kms1`) | A KMS or an HSM the service reaches |

## In the service: `make dev-ca`

`.project/dev_ca.sh` is the playbook of a hierarchy held in one instance.
The tiers are scopes that share no key, so the same commands serve two
instances, one without a network:

| Org | Project | Issuer |
| --- | ------- | ------ |
| `dev-root` | `root-certs` | `root`, self-signed with the template `root_ca` |
| `dev-root` | `l1-certs` | `l1`: a request, signed by `root` with `l1_ca`, activated |
| `dev` | org-wide | `issuing`: a request, signed by `l1` with `issuing_ca`, activated; the profiles `server`, `client`, `peer`, `ocsp`, `data_encryption`, `code_sign` and `timestamp` |

Start the service, sign in as an operator with a DPoP key
([README.md](../../../README.md), Certification Authority), and run:

```sh
make dev-ca
```

The files of each step are in `~/.trustyca/dev-ca` (`DEV_CA_DIR`):
`l1.csr`, `l1.pem`, `l1.chain.pem`, `l1.root.pem`, the same for `issuing`,
and `root.pem`, the trust anchor of the authority. Each step prints the
SHA-256 that the people of the other tier compare. A second run continues
the first: an issuer that is active is kept, one that waits for its
certificate is signed. The folder belongs to one authority: after the
database is made again, start with an empty folder, since the run refuses
the root and the signed files of another authority.

## Offline, with xpkitui

[`xpkitui`](https://github.com/effective-security/xpkitui) runs a key
ceremony from a plan and seals its evidence. A plan is a folder, one for
each CA, with the CA configuration of that CA only: what it signs, and
nothing else.

| Folder | What it makes | CA configuration |
| ------ | ------------- | ---------------- |
| `root/` | The key and the self-signed certificate of the root | `ca-config.root.yaml`: `ROOT`, `L1_CA` |
| `l1/` | The key and the certificate request of the L1 CA | `ca-config.l1.yaml`: `ISSUING_CA` |
| `shaken/` | The key and the self-signed certificate of a STIR/SHAKEN root | `ca-config.shaken_root.yaml`: `SHAKEN_ROOT`, `SHAKEN_CA` |

The plans keep the keys on the emulator `kms2` of the local stack
(`make start-localstack`). For production, copy a folder to the machine of
its CA and change `crypto.yaml` (the HSM), `csr/*.yaml` (the subject and
the key) and the `prefix` and `key_label` of `ceremony.yaml`; `etc/prod` of
`xpkitui` is the same layout with an HSM.

The ceremonies of the three tiers, each rehearsed first:

| # | Where | What | Takes | Gives |
| - | ----- | ---- | ----- | ----- |
| 1 | Root | `xpkitui etc/dev/ceremony/root`, the request session | | `dev_root.pem`, and `dev_root.key`, the URI of the key |
| 2 | L1 CA | `xpkitui etc/dev/ceremony/l1`, the request session | | `dev_l1_ca.csr`, and `dev_l1_ca.key` |
| 3 | Root | A new plan, "sign the request of another machine", with the profile `L1_CA` | The request of 2; the certificate and the key of 1; `root/ca-config.root.yaml` | `dev_l1_ca.pem` |
| 4 | Service | `trustyca ca issuer register --type Issuing` without a parent, then `trustyca ca issuer request --out issuing.csr`, in the org of the issuing CA | | `issuing.csr`, and its SHA-256 |
| 5 | L1 CA | A new plan, the same template, with the profile `ISSUING_CA` | The request of 4; the certificate of 3 and the key of 2; `l1/ca-config.l1.yaml` | `issuing.pem` |
| 6 | Service | `trustyca ca issuer activate --certificate issuing.pem --intermediates dev_l1_ca.pem --root dev_root.pem` | The certificate of 5 with its SHA-256, the certificates of 3 and 1 | The issuing CA is active |

Steps 4 to 6 are run for each issuing CA. Its key is made where it is used,
in the provider `issuing`, and only its request leaves the service. The
root and the L1 CA are no issuers of the service: it serves no CRL for
them.

A STIR/SHAKEN certification authority has a hierarchy of its own, with
another root and no CRL of its own (ATIS-1000080): `shaken/` makes its
root, and a ceremony with the profile `SHAKEN_CA` signs the request of an
issuer of the type `Shaken` as steps 4 to 6 do for an issuing CA. Its
profiles in the service are the templates `shaken`, `shaken_delegated_ca`
and `shaken_delegated` of the [catalog](../profiles/README.md).
