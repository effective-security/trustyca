# Integration tests

Black-box tests that run the service in containers, against a real
PostgreSQL, Redis and KMS emulator, and drive it through the shipped
`trustyca` and `trustycactl` CLIs, through `curl` playing the browser and
the Web UI, and through `openssl` as a relying party. The same command runs
locally and in GitHub CI:

```bash
make docker-citest
```

It builds both images (`make docker docker-tester`), runs the Go tests of
`setup.sh` (`setup_test.go`) and then `setup.sh`. It
needs Docker with compose v2, `hsm-tool` (`make tools`) and the Go module
cache of a `make build`: `make docker-build` compiles the binaries in a
`golang` container from that cache, offline. The host is x86-64 Linux with
glibc 2.38 or newer: `setup.sh` installs SoftHSM there for the offline
instance ([SoftHSM](#softhsm)).

## Layout

| path                        | what it is                                                                     |
| --------------------------- | ------------------------------------------------------------------------------ |
| `docker-compose.tester.yml` | the stack: two instances of the service (below) and the `test-runner`          |
| `setup.sh`                  | issues the PKI, installs SoftHSM, brings the stack up, runs the suite, tears it down |
| `setup_test.go`             | Go tests of what `setup.sh` refuses to replace, over stubs of `docker` and `hsm-tool` |
| `tests/run.sh`              | the driver: runs each `test_*.sh` and prints a summary                         |
| `tests/lib.sh`              | assertions, the CLI helpers (`login`, `trustyca_as`, `on_offline`) and the browser helpers |
| `tests/browser/xdg-open`    | headless stand-in for the browser `trustyca auth login` opens                  |
| `tests/if-trustyca-ready.sh`| waits for the three pods of the service before the suite starts                |
| `tests/test_*.sh`           | the tests themselves                                                           |

| test              | what it covers                                                                                           |
| ----------------- | -------------------------------------------------------------------------------------------------------- |
| `test_status.sh`  | the status routes of the three listeners, a guest caller, the `local` provider of a `local+` address      |
| `test_auth.sh`    | the bearer session of the CLI: login without an org, explicit creation and selection, sign-out with token revocation    |
| `test_cookies.sh` | the cookie session of the console: CORS, the cookies of the login, CSRF over gRPC-Web and REST, the org switch that replaces the cookies (`POST /v1/auth/org`), sign-out |
| `test_operator.sh` | the operator on the WFE through Admin: `trustycactl ca` with a DPoP login of `operator@trustyca.io` (the `jwt_dpop` roles of `trustyca-config.citest.yaml`), cross-org and filtered lists, the operator email on profile events in the customer org; a deployment that starts with no issuer, the key providers and the profile catalog, and the ceremony between two orgs with its files (request, signing step, activation); the DPoP token of another user, a bearer token and a client certificate are refused |
| `test_tiers.sh`   | invitation-only offline login, DPoP operator access and a hierarchy over the two instances: the root and the L1 CA on the offline one, with their keys in its SoftHSM token (the key provider `hsm`, listed with its manufacturer), each made by a ceremony that one operator asks for and the other approves by its digest (policy of two approvals: the direct call, a second approval of the same person, another digest, an execution before the approvals and a rejected ceremony are refused); the request of a tenant's issuing CA carried to the offline instance as a file, signed there by a ceremony of the L1 CA, and the certificate, chain and root carried back to activate it; then a tenant signs and revokes through the wfe of the web pod with `trustyca ca cert sign` and `ca cert revoke`, `openssl verify` checks the certificate to the root of the offline instance, and the AIA of the web pod answers OCSP (good, revoked) and serves the CRL and the issuer certificate at the URLs the certificate carries; then the issuing CA is renewed under its label: the old one signs until the activation that replaces it, and keeps its CRL and OCSP after it. Both instances list the public addresses of their issuers (`ca.issuer_urls` of the two overrides, the aia listener of the online instance): the offline one answers them with `ca metadata`, offers no OCSP address, and refuses a CRL address of its own listener |
| `test_customer.sh` | the flow of a customer in [LOCAL_TESTING.md](../../Documentation/LOCAL_TESTING.md), on the online instance and with `trustyca ca` only: Alice makes offline-org with a project for the root and one for the L1 CA, a policy of two approvals that Bob, a Security officer, gives to every ceremony (the root, and the key, the signing step and the activation of the L1 CA across the projects); then acme, whose issuing CA the L1 CA of offline-org signs as Alice switches orgs, made after Alice's CA calls in offline-org (the signing pod sees the new org through the grants cache the pods share in Redis), signs a server certificate that `openssl verify` checks to the root, and revokes it (OCSP). The roles, the org of the token (no `--org`, an org without a grant, an issuer of another org, the label of another project) are checked; the operator lists the result with `--org` and publishes the CRL of acme. Acme registers a KMS account of its own (the emulator, with an access key), verifies it, makes a pending issuer in it and cleans up; another org does not find it and a Security member may not manage it. A member reads the URL templates the server lists (`trustyca ca metadata`), and a root with another AIA address is refused |

Two images are built from the repository `Dockerfile`, both on Debian trixie,
since the binaries link the PKCS#11 provider with cgo:

- `effective-security/trustyca`: the service, distroless with glibc.
- `effective-security/trustyca-tester`: the runner, the CLIs plus bash, curl,
  jq and openssl.

## Two instances

The stack runs the service as a deployment whose root is kept off the
network does ([authorities.md](../../Documentation/design/authorities.md)):

| Instance | Containers | Network | Holds |
| -------- | ---------- | ------- | ----- |
| online | `trustyca`, the web pod: the `wfe` and `aia` listeners (`--backend-listen-url=none`), `api.local.trustyca.io` | `citest` | no issuer key: its `ca`, `admin` and `aia` service clients dial the signing pod |
| | `trustyca-ca`, the signing pod: the `backend` listener (`--wfe-listen-url=none --aia-listen-url=none`), `ca.local.trustyca.io` | `citest` | the key provider `kms` and the issuers of the tenants |
| | `sql`, `redis`, `kms` | `citest` | one database and one cache for the two pods |
| offline | `trustyca-offline`: every listener in one process, `offline.local.trustyca.io` | `offline` | the root and the L1 CA, in the key provider `hsm`, a SoftHSM token; `hsm` and the provider `offline` after it take the keys of the `Root` and `Intermediate` types only; no software key |
| | `sql-offline`, `kms-offline` | `offline` | its own database and KMS (the provider `offline`, and the account of an org); its cache is the memory of the process |

No service is on both networks, so the instances cannot reach each other.
Only the `test-runner` joins both: it is the person who carries a request
to the offline instance and a certificate back, as files. The instances
share no secret either: `TRUSTYCA_DP_SEED`, which makes the token signing
key, differs, so a token of one is refused by the other, and a user of one
is no user of the other. `on_offline <helper> ...` runs a helper of `lib.sh`
against the offline instance with a token storage of its own
(`/tmp/trustyca/offline/users/<user>`).

The four tests that were written for one process run unchanged against the
two pods of the online instance: every call of a tenant on `pb.CA` and
every OCSP request crosses from the web pod to the signing pod.

## SoftHSM

The offline instance keeps the keys of the root and the L1 CA in a PKCS#11
token, the key provider `hsm` of `trustyca-config.citest-offline.yaml`:
`test_tiers.sh` checks that `ca providers` lists it first, with the
manufacturer `SoftHSM` and the kind PKCS#11, and that both CAs name it.

A PKCS#11 module is loaded into the process that uses it. `setup.sh` installs
the module and the token `trustyca-citest` on the host with
`hsm-tool softhsm install`, out of the image of the `softhsm` service of
`docker-compose.trustyca.yml`, and the pod mounts the folder at the path it
has on the host, since the configuration of the token names the module by
its absolute path. The stack gives the pod `SOFTHSM2_CONF` and
`TRUSTYCA_SOFTHSM_DIR`, which the configuration of the key provider reads.

The folder is `~/.<project>/softhsm`, `~/.trustyca-ci/softhsm` by default,
and not `.citest`: the tool refuses a folder that other users can replace,
and a checkout is writable by its group under the usual umask of 002. Each
run replaces the token of the one before and erases its keys (`--force`).
So `setup.sh` replaces only what the suite made, and checks it before it
runs anything (`check_owner`): `ITEST_PROJECT=trustyca` is refused, since
it is the compose project of the development stack, whose containers the
suite would remove and whose folder `~/.trustyca/softhsm` has the token of
`make hsmconfig`; and so is a folder that has anything but the token
`trustyca-citest` of an earlier run. `setup_test.go` covers both, and
`make docker-citest` runs it first: `make test` leaves out `tests/`.
`setup.sh` gives the folder to the compose file (`ITEST_SOFTHSM_DIR`), whose
default is the folder of the project `trustyca-ci`: a command that is run by
hand on a stack that was kept needs the variable only with another project.
The tool makes the files for the user of the host only, and the service runs
as `nonroot`, so `setup.sh` opens this throw-away token, its PIN and its
module to every user. The folder stays after the suite; it has no key that
anything else uses.

## How a login works

The suite signs users in the way a person does, through the OAuth flow,
rather than minting tokens behind the server's back.

The `local` provider is offered only by an instance with
`service.environment: local` in cluster `local` (`config.Service.IsLocal`),
which the dev configuration is. It needs no external IdP: the authorize
end-point sends the caller to the callback on the host it was called on, and
the `local+` prefix is stripped, so `local+user1@trustyca.io` signs in as
`user1@trustyca.io`. Any other environment refuses the provider.

- The CLI (bearer session): `trustyca auth login local+user1@trustyca.io`
  starts the code flow, listens on `http://localhost:38987/login` and
  launches a browser. In the container `tests/browser/xdg-open` is that
  browser: it follows the redirects with curl and posts the `form_post`
  page of the callback to the CLI listener, which exchanges the one-time
  code for a token. Each user has its own token storage under
  `/tmp/trustyca/users/<user>`, which lets one test act as several people.
- The console (cookie session): `browser_login` requests
  `/v1/auth/authorize` with `response_type=cookie` and follows the callback
  with a cookie jar per user, and stops at the redirect to the console
  (`CONSOLE_ORIGIN`, `https://app.local.trustyca.io:4200`). The console
  helpers send every call from that origin with the cookies and the
  `X-CSRF-Token` header, over gRPC-Web (a framed empty message) or REST.

## Certificates and names

`setup.sh` issues a PKI of its own on every run, under the checked-in root
of the infrastructure PKI (`etc/dev/infra`), into
`tests/integration/.citest/certs` (gitignored): the developer's
`~/.trustyca/certs` is never read or rewritten. The files are world readable:
the service runs as `nonroot` and Redis as its own user.

The compose networks address the pods of the service as
`api.local.trustyca.io`, `ca.local.trustyca.io` and
`offline.local.trustyca.io`, Redis as `redis.local.trustyca.io` and
PostgreSQL as `sql.local.trustyca.io` and `sql-offline.local.trustyca.io`,
and the names are in the server, peer and store certificates (`--san` of
`.project/gen_certs.sh`), so every client verifies the server certificate.
The pods of both instances present certificates of this one infrastructure
PKI, which is no issuer of either: the hierarchy the tests build is made by
the service, and `test_tiers.sh` checks that the infrastructure root
verifies none of its certificates.
`api.local.trustyca.io` is a host under the cookie domain of the dev
configuration (`.local.trustyca.io`), so the cookies are accepted by the
cookie jar exactly as by a browser.

The certificates are ML-DSA, the default of the CSR profiles, except
`trustyca_store`, the ECDSA P-384 certificate of Redis and PostgreSQL, and
the ECDSA CA that issues it (`--ec-ca --store`): the Go clients do not list
ML-DSA in `signature_algorithms_cert`, and OpenSSL presents a certificate
only when the algorithm its issuer signed it with is listed there. Both servers admit
TLS 1.3 only. Redis requires a client certificate, and the service presents
its ML-DSA `trustyca_client` (`cache.redis.client_tls`). PostgreSQL refuses
a connection without TLS (`sql/trustycadb/start_tls.sh`) and authenticates
every role with its password (`sql/trustycadb/pg_hba.conf`); the service
verifies the server with `sslmode=verify-full`. `TRUSTYCA_SQL_CONN` names no
client certificate, because lib/pq refuses a private key that others can
read.

## Configuration

The pods of the online instance load `etc/dev/trustyca-config.yaml` with
`etc/dev/trustyca-config.citest.yaml` merged on top. The override only carries
what differs inside the container: the compose network names, the database
of `TRUSTYCA_SQL_CONN`, the KMS emulator as the one key provider of the
authorities (`ca.key_providers`: `kms`, `etc/dev/kms/aws-dev-kms.citest.yaml`,
for every authority type), the `ca` and `aia` service clients that dial the
signing pod, no tasks and no metrics. The TLS paths of the base file resolve because the
container sets `HOME=/home/nonroot` and mounts the stack's PKI on
`/home/nonroot/.trustyca/certs`; the CORS, cookie and authz settings are the
dev ones, which is what the cookie test checks.

The offline instance loads the same base with
`etc/dev/trustyca-config.citest-offline.yaml`: its own host name and
database, `cache.provider: memory`, the key provider `offline`
(`etc/dev/kms/aws-dev-kms.citest-offline.yaml`) for the `Root` and
`Intermediate` types, `ca.allow_software_keys: false`, and two operators,
whose approvals its ceremonies need.

`internal/config` TestLoadCitestOverride and TestLoadCitestOfflineOverride
load each override with the base.

## Running and debugging

```bash
# keep the stack up after the run
ITEST_KEEP_UP=1 make docker-citest

# re-run part of the suite against a stack that is still up. Name every file
# the ones you care about depend on: they share one shell.
docker compose -f tests/integration/docker-compose.tester.yml -p trustyca-ci \
    run --rm --no-deps test-runner \
    /opt/trustyca/tests/run.sh test_status.sh test_cookies.sh

# service logs: trustyca (web pod), trustyca-ca (signing pod), trustyca-offline
docker compose -f tests/integration/docker-compose.tester.yml -p trustyca-ci logs trustyca-ca
```

The test scripts are bind-mounted, so editing a `test_*.sh` and re-running the
command above needs no rebuild. Changing Go code does: `make docker docker-tester`.

The online instance publishes the WFE at `https://localhost:18880` and
AIA at `http://localhost:18888`. The offline WFE uses `https://localhost:28880`.
Both CLIs use the corresponding WFE. Backend ports stay inside Compose.

## Adding a test

Drop a `test_<area>.sh` in `tests/` and add it to the `SUITE` list in
`run.sh`. Files are sourced, in order, into one shell, so a test can use what
an earlier one exported: `test_auth.sh` leaves `user1` and `user2` signed in.
Use `fail`, `assert_eq`, `assert_ne`, `assert_contains`, `assert_empty`,
`assert_not_empty` and `assert_fails` from `lib.sh` and let the file run to
the end: the driver counts assertions, it does not stop at the first one.
