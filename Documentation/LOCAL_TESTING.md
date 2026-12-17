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
