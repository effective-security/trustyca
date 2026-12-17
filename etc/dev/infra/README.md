# The infrastructure PKI of a development deployment

The certificates here secure the deployment itself: the TLS of the
listeners, the identities of the service clients, and the TLS of Redis and
PostgreSQL. They are made by `.project/gen_certs.sh` with `hsm-tool`
(`make gen_test_certs`), under a root that is checked in so that a PKI made
again keeps its root.

This PKI is **no authority of the service**. Nothing that the service issues
chains to it, no CA of it is registered as an issuer, and its names say so
(`trusty_infra_*`). The authorities that issue certificates for tenants
belong to orgs: [../ceremony](../ceremony/README.md) makes one for
development.

## Hierarchy

```
trusty_infra_root        ML-DSA-65, self-signed, in root/
├── trusty_infra_ca      ML-DSA-44: the certificates of the service
│   ├── trustyca_server  the listeners (wfe, backend)
│   ├── trustyca_peer    a listener that is also a client of its peers
│   ├── trustyca_client  spiffe://trustyca/client
│   ├── trustyca_ra      spiffe://trustyca/ra
│   ├── trustyca_aia     spiffe://trustyca/aia
│   └── trustyca_jobs    spiffe://trustyca/jobs
└── trusty_infra_ec_ca   ECDSA P-384: the certificate of the stores
    └── trustyca_store   the TLS of Redis and PostgreSQL
```

The stores have a CA of their own because the Go clients leave ML-DSA out of
the `signature_algorithms_cert` extension of the handshake, and an OpenSSL
server presents a certificate only when the algorithm its issuer signed it
with is listed there. The ECDSA CA is signed by the ML-DSA root, so one root
is all a client trusts.

## Files

| File | What it is |
| ---- | ---------- |
| `root/trusty_infra_root.pem`, `.csr`, `.key.tar.gz` | The root. The key is in the archive, because `*.key` files are not committed; `make gen_test_certs` unpacks it |
| `ca-config.infra_root.yaml` | What the root signs: itself (`ROOT`) and the two CAs (`INFRA_CA`, which sign no CA certificate) |
| `ca-config.infra_ca.yaml` | What the CAs sign: `server`, `peer`, `client` |
| `csr/trusty_infra_*.yaml` | The requests of the three CAs |
| `csr/trustyca_*.yaml` | The requests of the certificates of the deployment |

`make gen_test_certs` writes the CAs and the certificates to
`~/.trustyca/certs`, with `trusty_infra_cabundle.pem` (the two CAs) and a
copy of the root; each certificate file ends with the certificate of its CA.
`make start-localstack` copies `trustyca_store` and the root to the folders
that Redis and PostgreSQL mount. The integration tests issue a PKI of their
own under the same root (`tests/integration/setup.sh`).

One certificate can be added to a PKI that exists without making the rest
again: leave out `--force`, and name what is wanted, as in the README of the
repository (Local stack).

`make gen_test_root` makes the root again, with a new key. Every certificate
is then issued again, and whoever trusted the old root (a browser, the
`--trusted-ca` of a client) trusts the new one.
