include .project/gomod-project.mk

SHA := $(shell git rev-parse HEAD)

# the data protection seed of every process that uses the dev database: the
# environment's seed when it sets one (the server started from a shell or the
# IDE inherits it), testseed otherwise (CI). A software issuer key wrapped
# under another seed cannot be loaded: see README.md, Troubleshooting.
ifeq ($(strip $(TRUSTYCA_DP_SEED)),)
TRUSTYCA_DP_SEED := testseed
endif
export TRUSTYCA_DP_SEED
export TRUSTYCA_GITHUB_CLIENT_ID=testclientid
export TRUSTYCA_GITHUB_CLIENT_SECRET=testclientsecret
export TRUSTYCA_GOOGLE_CLIENT_ID=testclientid
export TRUSTYCA_GOOGLE_CLIENT_SECRET=testclientsecret

# Container images built by `make docker` / `make docker-tester` and consumed
# by tests/integration/docker-compose.tester.yml.
ITEST_IMAGE ?= effective-security/trustyca
ITEST_TESTER_IMAGE ?= effective-security/trustyca-tester
ITEST_IMAGE_TAG ?= main
export ITEST_IMAGE
export ITEST_TESTER_IMAGE
export ITEST_IMAGE_TAG
# the binaries link the PKCS#11 provider with cgo: docker-build builds them in
# the golang image of the Go version of go.mod, on the Debian release of the
# images of the Dockerfile, so that they find the glibc they were built with
DOCKER_GO_IMAGE ?= golang:$(shell sed -n 's/^go //p' go.mod)-trixie

export COVERAGE_EXCLUSIONS="tests|third_party|api/pb/|main\.go|clisuite|testsuite\.go|mocks\.go|\.pb\.go|\.gen\.go"
export TRUSTYCA_DIR=${PROJ_ROOT}
BUILD_FLAGS=

.PHONY: *

.SILENT:

default: help

all: clean folders tools generate version change_log gen_test_certs start-localstack drop-sql start-sql build dry-run test

# restore the dev environment after reboot
restore: clean folders tools generate version gen_test_certs start-localstack drop-sql start-sql build dry-run

#
# clean produced files
#
clean:
	echo "Running clean ${PROJ_DATA_DIR}"
	rm -rf \
		${PROJ_DATA_DIR} \
		./bin \
		./.gopath \
		${COVPATH} \

tools:
	echo "*** installing tools"
	go install github.com/golangci/golangci-lint/v2/cmd/golangci-lint@v2.15.0
	go install github.com/princjef/gomarkdoc/cmd/gomarkdoc@latest
	go install github.com/effective-security/cov-report/cmd/cov-report@latest
	go install github.com/effective-security/xpkitui/cmd/xpkitui@latest
	# in the xpki version of go.mod: the token configuration that
	# `hsm-tool softhsm install` writes is read by the providers of this module
	go install github.com/effective-security/xpki/v2/cmd/hsm-tool@$(XPKI_VERSION)
	go install github.com/effective-security/xpki/v2/cmd/xpki-tool@latest
	go install github.com/effective-security/xdb/cmd/xdbcli@latest
	go install github.com/itchyny/gojq/cmd/gojq@latest
	go install -tags 'postgres' github.com/golang-migrate/migrate/v4/cmd/migrate@latest
	go install go.uber.org/mock/mockgen@latest
	# not used yet until jsonschema is used
	# go install github.com/effective-security/golangci-linters/cmd/custom-linters@v0.1.12

folders:
	echo "*** creating folders ${PROJ_DATA_DIR}/certs ${PROJ_DATA_DIR}/logs"
	mkdir -p ${PROJ_DATA_DIR}/certs \
		${PROJ_DATA_DIR}/logs
	chmod -R 0700 ${PROJ_DATA_DIR}

version:
	echo "*** building version $(GIT_VERSION)"
	gofmt -r '"GIT_VERSION" -> "$(GIT_VERSION)"' api/version/current.template > api/version/current.go

build_client:
	echo "*** Building client"
	go build ${BUILD_FLAGS} -o ${PROJ_ROOT}/bin/trustyca ./cmd/trustyca

build_svc:
	echo "*** Building service"
	go build ${BUILD_FLAGS} -o ${PROJ_ROOT}/bin/trustycasvc ./cmd/trustycasvc

build_trustycactl:
	echo "*** Building trustycactl"
	go build ${BUILD_FLAGS} -o ${PROJ_ROOT}/bin/trustycactl ./cmd/trustycactl

build: build_svc build_trustycactl build_client

dry-run:
	echo "*** starting dry-run"
	${PROJ_ROOT}/bin/trustycasvc --dry-run 2>/dev/null
	echo "*** dry-run completed"

change_log:
	echo "Recent changes" > ./change_log.txt
	echo "Build Version: $(GIT_VERSION)" >> ./change_log.txt
	echo "Commit: $(GIT_HASH)" >> ./change_log.txt
	echo "==================================" >> ./change_log.txt
	git log -n 20 --pretty=oneline --abbrev-commit >> ./change_log.txt

commit_version:
	echo "*** committing version"
	git add .; git commit -m "Updated version"

# INFRA_DIR has the infrastructure PKI of a development deployment: the
# checked-in root, the CSR profiles and the CA configuration of each CA
# (etc/dev/infra/README.md). It secures the listeners, the service clients,
# Redis and PostgreSQL, and is no authority of the service: `dev-ca` makes
# one of those.
INFRA_DIR := $(PROJ_ROOT)/etc/dev/infra
INFRA_ROOT := $(INFRA_DIR)/root/trusty_infra_root

infra_root:
	echo "*** extracting the root of the infrastructure PKI"
	mkdir -p ${PROJ_DATA_DIR}/certs
	tar -xzvf $(INFRA_ROOT).key.tar.gz -C $(INFRA_DIR)/root/
	cp $(INFRA_ROOT).pem ${PROJ_DATA_DIR}/certs/trusty_infra_root.pem

# gen_test_root makes the checked-in root again, with a new key: every
# certificate of `gen_test_certs` and of the integration tests is issued
# under it, so commit the new files together
gen_test_root:
	echo "*** generating the root of the infrastructure PKI"
	$(PROJ_ROOT)/.project/gen_certs.sh \
		--hsm-config inmem \
		--root-ca-config $(INFRA_DIR)/ca-config.infra_root.yaml \
		--output-dir $(INFRA_DIR)/root \
		--csr-dir $(INFRA_DIR)/csr \
		--key-label test_ \
		--root --force
	cd $(INFRA_DIR)/root && tar -cvzf trusty_infra_root.key.tar.gz trusty_infra_root.key

# TEST_CERTS_SAN is added to the server, peer and store certificates on top
# of localhost and the host name (gen_certs.sh --san replaces the san list
# of the CSR profiles): api.local.trustyca.io is the wfe under the dev cookie
# domain, the API host of the console in cookie mode (README.md, Web UI
# sessions). The integration test stack issues its own (tests/integration).
#
# The default key of the CSR profiles is ML-DSA. `--ec-ca --store` add the
# ECDSA P-384 CA and trustyca_store, the TLS certificate of Redis and
# PostgreSQL, which cannot be issued by an ML-DSA CA while the Go clients
# leave ML-DSA out of signature_algorithms_cert (gen_certs.sh).
TEST_CERTS_SAN ?= 127.0.0.1,api.local.trustyca.io

gen_test_certs: infra_root
	echo "*** Running gen_test_certs"
	echo "*** generating the infrastructure PKI"
	$(PROJ_ROOT)/.project/gen_certs.sh \
		--hsm-config inmem \
		--root-ca-config $(INFRA_DIR)/ca-config.infra_root.yaml \
		--ca-config $(INFRA_DIR)/ca-config.infra_ca.yaml \
		--output-dir ${PROJ_DATA_DIR}/certs \
		--csr-dir $(INFRA_DIR)/csr \
		--csr-prefix trustyca_ \
		--out-prefix trustyca_ \
		--key-label test_ \
		--san $(TEST_CERTS_SAN) \
		--root-ca $(INFRA_ROOT).pem \
		--root-ca-key $(INFRA_ROOT).key \
		--ca --ec-ca --bundle --server --peer --client --ra --aia --store --force

# XPKI_VERSION is the version of xpki in go.mod, for the tools that go with it
XPKI_VERSION = $(shell go list -m -f '{{.Version}}' github.com/effective-security/xpki/v2)

# SoftHSM for the PKCS#11 path of the key providers: the provider `hsm` of
# etc/dev/trustyca-config.hsm.yaml and the token tests (testutils.RequireSoftHSM).
# A PKCS#11 module is loaded into the process that uses it, so hsmconfig copies
# the module out of the image of the `softhsm` service of
# docker-compose.trustyca.yml and makes a token, with `hsm-tool softhsm install`.
# It needs Docker, x86-64 Linux and glibc 2.38 or newer, and nothing else of
# the dev environment needs it. Everything goes to SOFTHSM_DIR, a folder of the
# user: it holds a PIN and a library that gets loaded. An installation that is
# there is kept, with its keys; `make clean` removes it with PROJ_DATA_DIR.
# A process that loads the module is started with SOFTHSM2_CONF (README.md).
SOFTHSM_DIR := $(PROJ_DATA_DIR)/softhsm
SOFTHSM_TOKEN := trustyca-dev
SOFTHSM_IMAGE = $(shell awk '/^  softhsm:/ {found=1} found && $$1 == "image:" {print $$2; exit}' $(PROJ_ROOT)/docker-compose.trustyca.yml)

hsmconfig:
	echo "*** installing SoftHSM in $(SOFTHSM_DIR)"
	if [ -f "$(SOFTHSM_DIR)/token.json" ]; then \
		echo "*** $(SOFTHSM_DIR)/token.json exists: the token and its keys are kept (make hsmconfig-reset replaces them)"; \
	else \
		hsm-tool softhsm install \
			--dir "$(SOFTHSM_DIR)" \
			--token "$(SOFTHSM_TOKEN)" \
			--image "$(SOFTHSM_IMAGE)"; \
	fi
	SOFTHSM2_CONF="$(SOFTHSM_DIR)/softhsm2.conf" hsm-tool --cfg "$(SOFTHSM_DIR)/token.json" hsm key list

# hsmconfig-reset installs SoftHSM again with a new token. It ERASES the keys
# of the token: an issuer of the dev database whose key was there signs no more.
hsmconfig-reset:
	echo "*** replacing SoftHSM and its token in $(SOFTHSM_DIR): the keys of the token are erased"
	hsm-tool softhsm install --force \
		--dir "$(SOFTHSM_DIR)" \
		--token "$(SOFTHSM_TOKEN)" \
		--image "$(SOFTHSM_IMAGE)"
	SOFTHSM2_CONF="$(SOFTHSM_DIR)/softhsm2.conf" hsm-tool --cfg "$(SOFTHSM_DIR)/token.json" hsm key list

# dev-ca makes the authority of the local instance in the service itself:
# the orgs dev-root (the root and the L1 CA, in a project each) and dev (the
# issuing CA and its profiles), with the files of each signing step in
# ~/.trustyca/dev-ca. The service is running, and the caller is signed in
# as an operator with a DPoP key (README.md, Certification Authority). A
# second run continues the first (.project/dev_ca.sh).
dev-ca:
	echo "*** making the development authority"
	$(PROJ_ROOT)/.project/dev_ca.sh

start-localstack:
	echo "*** starting localstack"
	# Redis and PostgreSQL serve TLS with the ECDSA trustyca_store certificate
	# of `gen_test_certs`; re-create their folders with it. The files are
	# world readable, since the servers run as users of their containers.
	@[ -f ${PROJ_DATA_DIR}/certs/trustyca_store.key ] || { echo "*** ${PROJ_DATA_DIR}/certs/trustyca_store.key not found: run 'make gen_test_certs' (README.md, Local stack)"; exit 1; }
	rm -rf ${PROJ_DATA_DIR}/redis ${PROJ_DATA_DIR}/pg
	mkdir -p ${PROJ_DATA_DIR}/redis ${PROJ_DATA_DIR}/pg
	cp $(INFRA_ROOT).pem ${PROJ_DATA_DIR}/certs/trustyca_store.pem ${PROJ_DATA_DIR}/certs/trustyca_store.key ${PROJ_DATA_DIR}/redis
	cp $(INFRA_ROOT).pem ${PROJ_DATA_DIR}/certs/trustyca_store.pem ${PROJ_DATA_DIR}/certs/trustyca_store.key ${PROJ_DATA_DIR}/pg
	chmod 644 ${PROJ_DATA_DIR}/redis/* ${PROJ_DATA_DIR}/pg/*
	#
	PROJ_DATA_DIR=$(PROJ_DATA_DIR) docker compose -f docker-compose.trustyca.yml -p trustyca up -d --force-recreate --remove-orphans
	# allow to start SQL
	sleep 3
	#
	aws configure set aws_access_key_id "dummy" --profile localstack
	aws configure set aws_secret_access_key "dummy" --profile localstack
	aws configure set region "us-west-2" --profile localstack
	aws configure set output "table" --profile localstack

create-kms-key:
	@echo "Checking for existing alias 'alias/trustyca-dp'..."
	ALIAS_INFO=$$(aws --endpoint-url=http://localhost:54566 kms list-aliases --profile localstack --output json | gojq -r '.Aliases[] | select(.AliasName=="alias/trustyca-dp")'); \
	if [ -n "$$ALIAS_INFO" ]; then \
		KEY_ID=$$(echo "$$ALIAS_INFO" | gojq -r '.TargetKeyId'); \
		echo "Alias 'alias/trustyca-dp' already exists. Using KeyId: $$KEY_ID"; \
	else \
		KEY_ID=$$(aws --endpoint-url=http://localhost:54566 kms create-key --description "trustyca-dp" --profile localstack --output json | gojq -r '.KeyMetadata.KeyId'); \
		aws --endpoint-url=http://localhost:54566 kms create-alias --alias-name alias/trustyca-dp --target-key-id $$KEY_ID --profile localstack --output table | cat; \
		echo "Created new KMS key and alias. KeyId: $$KEY_ID"; \
	fi

# SQL_CONN_TLS is the TLS part of the dev connection string that start-sql
# writes: PostgreSQL admits TLS 1.3 only (sql/trustycadb/start_tls.sh), the
# client verifies its certificate against the root of the infrastructure
# PKI, and presents the ML-DSA client certificate. The password
# authenticates (pg_hba.conf); the server does not require the certificate,
# it refuses one of another root.
SQL_CONN_TLS ?= sslmode=verify-full&ssl_min_protocol_version=TLSv1.3&sslrootcert=$(PROJ_DATA_DIR)/certs/trusty_infra_root.pem&sslcert=$(PROJ_DATA_DIR)/certs/trustyca_client.pem&sslkey=$(PROJ_DATA_DIR)/certs/trustyca_client.key

start-sql:
	echo "*** creating SQL tables for unittest"
	$(PROJ_ROOT)/sql/trustycadb/wait_sql.sh localhost 55432 postgres postgres
	docker exec -e 'PGPASSWORD=postgres' trustyca-sql-unittest-1 psql -h localhost -p 55432 -U postgres -a -f /trustyca_sql/trustycadb/create_local_db.sql
	docker exec -e 'PGPASSWORD=postgres' trustyca-sql-unittest-1 psql -h localhost -p 55432 -U postgres -lqt
	# escape password for postgres. TLS 1.3 with the server verified against
	# the dev root; the service presents its ML-DSA client certificate.
	echo "postgres://trustyca:trustyca%3Flocal%23%26@localhost:55432?$(SQL_CONN_TLS)&dbname=trustycadb" > etc/dev/sql-conn-trustycadb.unittest.txt

start-sql-dev:
	echo "*** creating SQL tables for development"
	$(PROJ_ROOT)/sql/trustycadb/wait_sql.sh localhost 55433 postgres postgres
	docker exec -e 'PGPASSWORD=postgres' trustyca-sql-dev-1 psql -h localhost -p 55433 -U postgres -a -f /trustyca_sql/trustycadb/create_local_db.sql
	docker exec -e 'PGPASSWORD=postgres' trustyca-sql-dev-1 psql -h localhost -p 55433 -U postgres -lqt
	# escape password for postgres. TLS 1.3 with the server verified against
	# the dev root; the service presents its ML-DSA client certificate.
	echo "postgres://trustyca:trustyca%3Flocal%23%26@localhost:55433?$(SQL_CONN_TLS)&dbname=trustycadb" > etc/dev/sql-conn-trustycadb.dev.txt

drop-sql:
	echo "*** dropping SQL tables for unittest"
	$(PROJ_ROOT)/sql/trustycadb/wait_sql.sh localhost 55432 postgres postgres
	docker exec -e 'PGPASSWORD=postgres' trustyca-sql-unittest-1 psql -h localhost -p 55432 -U postgres -a -f /trustyca_sql/trustycadb/drop_local_db.sql
	docker exec -e 'PGPASSWORD=postgres' trustyca-sql-unittest-1 psql -h localhost -p 55432 -U postgres -lqt

drop-sql-dev:
	echo "*** dropping SQL tables for development"
	$(PROJ_ROOT)/sql/trustycadb/wait_sql.sh localhost 55433 postgres postgres
	docker exec -e 'PGPASSWORD=postgres' trustyca-sql-dev-1 psql -h localhost -p 55433 -U postgres -a -f /trustyca_sql/trustycadb/drop_local_db.sql
	docker exec -e 'PGPASSWORD=postgres' trustyca-sql-dev-1 psql -h localhost -p 55433 -U postgres -lqt

gen-sql-schema: #dry-run
	echo "*** generating SQL schema"
	echo "\`\`\`" > internal/db/README.md && \
	bin/xdbcli --sql-source=file://etc/dev/sql-conn-trustycadb.unittest.txt \
		schema columns --dependencies --schema trustyca --db trustycadb >> internal/db/README.md && \
	echo "\`\`\`" >> internal/db/README.md
	#rm -f ./internal/db/model/*.gen.go ./internal/db/schema/*.gen.go
	bin/xdbcli --sql-source=file://etc/dev/sql-conn-trustycadb.unittest.txt \
		schema generate --db trustycadb \
		--schema trustyca \
		--types-def internal/db/schema/typesmap.yaml \
		--imports github.com/effective-security/trustyca/api/pb \
		--dependencies \
		--out-model internal/db/model \
		--out-schema internal/db/schema \
		--view vw_membership_info \
		--view vw_revoked_certificate
	#goimports -w ./internal/db/model/*.gen.go ./internal/db/schema/*.gen.go

# docker-build builds the linux binaries of the images into bin/linux with
# the host's module cache, read-only and offline, so the container needs no
# network and no credentials: run `make build` (or `go mod download`) first.
docker-build:
	echo "*** building the linux binaries of the images in $(DOCKER_GO_IMAGE)"
	mkdir -p $(PROJ_ROOT)/bin/linux $(PROJ_ROOT)/.tmp/docker-gocache
	docker run --rm \
		--user $$(id -u):$$(id -g) \
		-v $(PROJ_ROOT):/src \
		-v $$(go env GOMODCACHE):/go/pkg/mod:ro \
		-e HOME=/tmp \
		-e GOCACHE=/src/.tmp/docker-gocache \
		-e GOMODCACHE=/go/pkg/mod \
		-e GOPROXY=off \
		-e GOFLAGS="-mod=readonly -buildvcs=false" \
		-e GOTOOLCHAIN=local \
		-w /src \
		$(DOCKER_GO_IMAGE) \
		sh -c 'for cmd in trustycasvc trustyca trustycactl; do go build ${BUILD_FLAGS} -o bin/linux/$$cmd ./cmd/$$cmd || exit 1; done'

docker: change_log docker-build
	echo "*** building $(ITEST_IMAGE):$(ITEST_IMAGE_TAG)"
	docker build -f Dockerfile --target runtime -t $(ITEST_IMAGE):$(ITEST_IMAGE_TAG) .

docker-tester: docker-build
	echo "*** building $(ITEST_TESTER_IMAGE):$(ITEST_IMAGE_TAG)"
	docker build -f Dockerfile --target tester -t $(ITEST_TESTER_IMAGE):$(ITEST_IMAGE_TAG) .

docker-push: docker
	[ ! -z ${DOCKER_PASSWORD} ] && echo "${DOCKER_PASSWORD}" | docker login -u "${DOCKER_USERNAME}" --password-stdin || echo "skipping docker login"
	docker push $(ITEST_IMAGE):$(ITEST_IMAGE_TAG)
	#[ ! -z ${DOCKER_NUMBER} ] && docker push effective-security/trustyca:${DOCKER_NUMBER} || echo "skipping docker version, pushing latest only"

# docker-citest builds both images and runs the integration suite of
# tests/integration in its own compose stack, with its own throw-away PKI
# (tests/integration/README.md); it never touches ~/.trustyca or the dev DB.
# The Go tests of tests/integration, which `make test` leaves out with the
# rest of tests/, check first that setup.sh refuses what is not of the suite.
docker-citest: docker docker-tester
	go test -count=1 ./tests/integration
	cd ./tests/integration && ./setup.sh

proto: proto-pub proto-priv
	echo "*** built protos"

proto-pub:
	echo "*** building public proto in $(PROJ_ROOT)/api/pb"
	mkdir -p ./api/pb/mockpb ./api/pb/openapi ./api/pb/proxypb
	docker run --rm \
	    --user $(UID):$(GID) \
		-v $(PROJ_ROOT)/api/pb:/dirs \
		-v $(PROJ_ROOT)/api/pb/third_party:/third_party \
		--name protoc-gen-go \
		effectivesecurity/protoc-gen-go:sha-6778989 \
		--i "-I /third_party" \
		--dirs /dirs/protos \
		--golang ./.. \
		--enum pb ./.. \
		--http pb ./.. \
		--json ./.. \
		--mock ./.. \
		--proxy ./.. \
		--methods ./.. \
		--oapi output_mode=source_relative,naming=proto:./../openapi
	goimports -l -w ./api/pb
	gofmt -s -l -w -r 'interface{} -> any' ./api/pb
	# remove empty generated openapi files without any service
	rm -rf ./api/pb/openapi/types.openapi.yaml

proto-priv:
	echo "*** building private proto in $(PROJ_ROOT)/privpb"
	mkdir -p ./privpb/mockpb
	docker run --rm \
		--user $(UID):$(GID) \
		-v $(PROJ_ROOT)/privpb:/dirs \
		-v $(PROJ_ROOT)/api/pb/protos:/trustyca \
		-v $(PROJ_ROOT)/api/pb/third_party:/third_party \
		--name protoc-gen-go \
		effectivesecurity/protoc-gen-go:sha-6778989 \
		--i "-I /trustyca -I /third_party" \
		--dirs /dirs/protos \
		--golang ./.. \
		--json ./.. \
		--enum privpb ./.. \
		--mock ./.. \
		--http privpb ./.. \
		--methods ./.. \
		--proxy ./..
	rm -rf ./privpb/modelpb
	goimports -l -w ./privpb
	gofmt -s -l -w -r 'interface{} -> any' ./privpb

docs:
	echo "*** generating Docs"
	rm -rf Documentation/api
	mkdir -p Documentation/api
	for pkg in $$(go list ./... | grep -v '/cmd/' | grep -v '/tests/' | grep -v '/mocks/' | grep -v '/pb/' | grep -v '/privpb/'| grep -v 'api/cli/' | grep -v 'internal/ctl/'| grep -v 'server/tasks'); do \
		out=Documentation/api/$$(echo $$pkg | sed 's#${REPO_NAME}/##; s#/#_#g').md; \
		gomarkdoc --output $$out --repository.default-branch main $$pkg || exit 1; \
	done
	echo "API reference written to Documentation/api"
	echo "\`\`\`bash" > ./Documentation/cli/trustyca.md
	bin/trustyca --help >> ./Documentation/cli/trustyca.md
	echo "\`\`\`" >> ./Documentation/cli/trustyca.md
	echo "\`\`\`bash" > ./Documentation/cli/trustycactl.md
	bin/trustycactl --help >> ./Documentation/cli/trustycactl.md
	echo "\`\`\`" >> ./Documentation/cli/trustycactl.md
	echo "CLI reference written to Documentation/cli"