# Profile catalog

The templates of the profile catalog of the dev instance
(`ca.profile_catalog`). One YAML file per template, named after it, in the
shape of the profiles of a ca-config file. The service reads the folder
when the signing pod starts and refuses to start with a template that does
not validate.

A template signs nothing and belongs to no org. An org copies one into a
profile of its own (`RegisterProfile` with `Template`, or
`trustycactl ca profile register --template`) and binds the copy to one of
its issuers; a later change here does not touch the copy.

| Template              | Purpose                                                   | Signed by                    |
| --------------------- | --------------------------------------------------------- | ---------------------------- |
| `root_ca`             | Self-signed root of an authority                          | Itself                       |
| `l1_ca`               | Intermediate CA that signs CA certificates only           | The root                     |
| `issuing_ca`          | CA that signs end-entity certificates                     | The L1 CA                    |
| `server`              | TLS server certificate                                    | An issuing CA                |
| `client`              | TLS client certificate                                    | An issuing CA                |
| `peer`                | TLS certificate for both sides of mutual authentication   | An issuing CA                |
| `ocsp`                | Delegated OCSP responder of an issuer                     | Any issuer that allows it    |
| `code_sign`           | Code signing certificate                                  | An issuing CA                |
| `timestamp`           | Time stamping authority certificate (RFC 3161)            | An issuing CA                |
| `data_encryption`     | Certificate whose RSA key wraps keys and encrypts data    | An issuing CA                |
| `shaken_root_ca`      | Root of a STIR/SHAKEN certification authority             | Itself                       |
| `shaken_ca`           | Intermediate CA of a STIR/SHAKEN certification authority  | The STIR/SHAKEN root         |
| `shaken`              | STI certificate of a service provider                     | A STIR/SHAKEN CA             |
| `shaken_delegated_ca` | Delegate intermediate CA of a service provider            | A STIR/SHAKEN CA             |
| `shaken_delegated`    | Delegate end-entity certificate                           | A delegate intermediate CA   |

A template without `issuer_label` is bound when it is copied (`--issuer`).
`issuer_label: "*"` binds the copy to any issuer of the org that lists it in
its allowed profiles.

The STIR/SHAKEN templates follow ATIS-1000080 clause 6.4.1 (the delegate
ones ATIS-1000092): a CA certificate has the single key usage `cert sign`,
an end-entity certificate `digital signature`, keys are P-256 or P-384, and
every certificate below the root names the CRL of the policy administrator
(STI-PA) with its issuer and the certificate policy. Their CRL address,
CRL issuer and policy OID are those of the ATIS example: set the ones of
the policy administrator of the deployment before use. A STIR/SHAKEN
issuer is registered without AIA, CRL and OCSP addresses: the standard
allows no other extension, and the STI-PA publishes the only CRL.
