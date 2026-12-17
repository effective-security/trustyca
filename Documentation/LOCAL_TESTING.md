# LOCAL TESTING

This file provides basic examples to use CLI/CTL

## Start service

Use dev SQL config to isolate from unit tests

```sh
bin/trustycasvc
```

## Login

Use `local+` to your email to create multiple users.

Ensure Admin role:

```sh
bin/trustycactl -s local auth login local+denis@tbilicode.com --dpop-key default

bin/trustycactl -s local caller
 Subject │ 757259112449900940
 Role    │ trustyca-admin
```

## Examples

```sh
alias trustycactl='bin/trustycactl -s local -r ~/.trustyca/certs/trusty_infra_root.pem --storage ~/.trustyca'
# once: a DPoP key, and a login bound to it as an operator (the local
# provider signs local+denis@tbilicode.com in as denis@tbilicode.com)
trustycactl -s local dpop-key gen default
bin/trustyca -s local auth login local+denis@tbilicode.com --dpop-key default
# the issuers and the certificates of every org: none in a new deployment
trustycactl ca issuer list
trustycactl ca cert list --limit 20
# shared catalog and profiles across orgs
trustycactl ca profile templates
trustycactl ca profile list
# narrow the result to one org before onboarding it
trustycactl ca profile list --org $ORG
trustycactl ca providers --org $ORG
# its root, self-signed with the copy of a template of the catalog
trustycactl ca profile register --org $ORG --template root_ca
trustycactl ca issuer register --org $ORG --label root --type Root --cn "Example Root CA" --profile root_ca \
    --crl-url http://localhost:8888/v1/crl/:ISSUER_ID \
    --aia-url http://localhost:8888/v1/cert/:ISSUER_ID
# its issuing CA, signed by the root in the same scope, with its OCSP responder
trustycactl ca profile register --org $ORG --template issuing_ca --issuer root
trustycactl ca profile register --org $ORG --template ocsp
trustycactl ca issuer register --org $ORG --label issuing --type Issuing --cn "Example Issuing CA" \
    --parent $ROOT --profile issuing_ca --ocsp-profile ocsp --allowed-profiles ocsp \
    --crl-url http://localhost:8888/v1/crl/:ISSUER_ID \
    --ocsp-url http://localhost:8888/v1/ocspi/:ISSUER_ID \
    --aia-url http://localhost:8888/v1/cert/:ISSUER_ID
# the profiles of the certificates it signs: copies of templates, or files
trustycactl ca profile register --org $ORG --template server --issuer issuing
trustycactl ca profile register --org $ORG --template code_sign --label signer --issuer issuing --expiry 720h
trustycactl ca profile register --org $ORG --file etc/dev/profiles/client.yaml --issuer issuing
# the CA of the org
trustycactl ca issuer list --org $ORG
trustycactl ca root list --org $ORG
trustycactl ca cert revoke --org $ORG $CERT_ID --reason KeyCompromise
trustycactl ca crl publish --org $ORG --force
```
