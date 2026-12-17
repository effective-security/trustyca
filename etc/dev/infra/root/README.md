# The root of the development infrastructure PKI

`trusty_infra_root` is the root of the certificates that secure a development
deployment ([../README.md](../README.md)). It is for development only: its
key is in this repository.

It is made again with `make gen_test_root`:

```sh
.project/gen_certs.sh \
    --hsm-config inmem \
    --root-ca-config etc/dev/infra/ca-config.infra_root.yaml \
    --output-dir etc/dev/infra/root \
    --csr-dir etc/dev/infra/csr \
    --key-label test_ \
    --root --force
cd etc/dev/infra/root && tar -cvzf trusty_infra_root.key.tar.gz trusty_infra_root.key
```
