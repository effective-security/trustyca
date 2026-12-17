#!/bin/bash
set -e
#
# gen_certs.sh makes the infrastructure PKI of a deployment with hsm-tool:
# the root, the CA of the service certificates, the ECDSA CA of the stores
# and the certificates they issue (etc/dev/infra/README.md). It makes no
# authority of the service: the CAs that issue for tenants belong to orgs.
#
#   --output-dir {dir}      - specifies output folder
#   --out-prefix {prefix}   - specifies prefix of the output files of the certificates (trustyca_)
#   --ca-prefix {prefix}    - specifies prefix of the files and CSR profiles of the CAs, by default trusty_infra_
#   --csr-dir {dir}         - specifies folder with CSR profiles
#   --csr-prefix {prefix}   - specifies prefix of the CSR profiles of the certificates (trustyca_)
#   --key-label {prefix}    - specifies prefix for key label, by default empty
#   --hsm-config            - specifies HSM provider file
#   --crypto                - specifies additional HSM provider file
#   --root-ca-config        - specifies the CA configuration of the root: what it signs (ROOT, INFRA_CA)
#   --ca-config             - specifies the CA configuration of the CAs: what they sign (server, peer, client)
#   --root-ca {cert}        - specifies root CA certificate
#   --root-ca-key {key}     - specifies root CA key
#   --root                  - specifies if Root CA certificate and key should be generated
#   --ca                    - specifies if the CA of the service certificates should be generated
#   --ec-ca                 - specifies if the ECDSA CA of the stores should be generated
#   --store                 - specifies if the TLS server certificate of Redis and PostgreSQL should be generated
#   --server                - specifies if server TLS certificate and key should be generated
#   --client                - specifies if client certificate and key should be generated
#   --jobs                  - specifies if jobs certificate and key should be generated
#   --peer                  - specifies if peer and admin service certificates and keys should be generated
#   --ra                    - specifies if the RA service certificate (spiffe://trustyca/ra) should be generated
#   --aia                   - specifies if the AIA service certificate (spiffe://trustyca/aia) should be generated
#   --bundle                - specifies if the bundle of the CAs under the root should be created
#   --san                   - specifies SAN for server, peer and store certs
#   --force                 - specifies to force issuing the cert even if it exists
#   --verbose               - specifies to enable verbose logs
#

CA_PREFIX=trusty_infra_

POSITIONAL=()
while [[ $# -gt 0 ]]
do
key="$1"

case $key in
    -o|--output-dir|--out-dir)
    OUT_DIR="$2"
    shift # past argument
    shift # past value
    ;;
    --output-prefix|--out-prefix)
    OUT_PREFIX="$2"
    shift # past argument
    shift # past value
    ;;
    --ca-prefix)
    CA_PREFIX="$2"
    shift # past argument
    shift # past value
    ;;
    --csr-dir)
    CSR_DIR="$2"
    shift # past argument
    shift # past value
    ;;
    --csr-prefix)
    CSR_PREFIX="$2"
    shift # past argument
    shift # past value
    ;;
    -l|--key-label)
    KEY_LABEL="$2"
    shift # past argument
    shift # past value
    ;;
    --root-ca-config)
    ROOT_CA_CONFIG="$2"
    shift # past argument
    shift # past value
    ;;
    -c|--ca-config)
    CA_CONFIG="$2"
    shift # past argument
    shift # past value
    ;;
    --hsm-config)
    HSM_CONFIG="$2"
    shift # past argument
    shift # past value
    ;;
    --crypto)
    CRYPTO_PROV="--crypto=$2"
    shift # past argument
    shift # past value
    ;;
    --root-ca)
    ROOT_CA_CERT="$2"
    shift # past argument
    shift # past value
    ;;
    --root-ca-key)
    ROOT_CA_KEY="$2"
    shift # past argument
    shift # past value
    ;;
    --root)
    ROOTCA=YES
    shift # past argument
    ;;
    --ca)
    CA=YES
    shift # past argument
    ;;
    --ec-ca)
    ECCA=YES
    shift # past argument
    ;;
    --store)
    STORE=YES
    shift # past argument
    ;;
    --server)
    SERVER=YES
    shift # past argument
    ;;
    --client)
    CLIENT=YES
    shift # past argument
    ;;
    --jobs)
    JOBS=YES
    shift # past argument
    ;;
    --peers|--peer)
    PEERS=YES
    shift # past argument
    ;;
    --ra)
    RA=YES
    shift # past argument
    ;;
    --aia)
    AIA=YES
    shift # past argument
    ;;
    --force)
    FORCE=YES
    shift # past argument
    ;;
    --bundle)
    BUNDLE=YES
    shift # past argument
    ;;
    --san|--SAN)
    SAN="$2"
    shift # past argument
    shift # past value
    ;;
    --verbose)
    FLAGS="-D"
    shift # past argument
    ;;
    *)
    echo "invalid flag $key: use --help to see the option"
    exit 1
esac
done
set -- "${POSITIONAL[@]}" # restore positional parameters

[ -z "$OUT_DIR" ] &&  echo "Specify --output-dir" && exit 1
[ -z "$CSR_DIR" ] &&  echo "Specify --csr-dir" && exit 1
[ -z "$HSM_CONFIG" ] && echo "Specify --hsm-config" && exit 1
if [[ "$ROOTCA" == "YES" || "$CA" == "YES" || "$ECCA" == "YES" ]]; then
    [ -z "$ROOT_CA_CONFIG" ] && echo "Specify --root-ca-config" && exit 1
fi
if [[ "$STORE" == "YES" || "$SERVER" == "YES" || "$CLIENT" == "YES" || "$JOBS" == "YES" || "$PEERS" == "YES" || "$RA" == "YES" || "$AIA" == "YES" ]]; then
    [ -z "$CA_CONFIG" ] && echo "Specify --ca-config" && exit 1
fi
[ -z "$ROOT_CA_CERT" ] && ROOT_CA_CERT=${OUT_DIR}/${CA_PREFIX}root.pem
[ -z "$ROOT_CA_KEY" ] && ROOT_CA_KEY=${OUT_DIR}/${CA_PREFIX}root.key
[ -z "$SAN" ] && SAN=127.0.0.1

HOSTNAME=`hostname`
CABUNDLE=${OUT_DIR}/${CA_PREFIX}cabundle.pem
# the CA of the service certificates and the ECDSA CA of the stores
INFRA_CA=${OUT_DIR}/${CA_PREFIX}ca
INFRA_EC_CA=${OUT_DIR}/${CA_PREFIX}ec_ca

echo "FLAGS          = ${FLAGS}"
echo "OUT_DIR        = ${OUT_DIR}"
echo "OUT_PREFIX     = ${OUT_PREFIX}"
echo "CA_PREFIX      = ${CA_PREFIX}"
echo "CSR_DIR        = ${CSR_DIR}"
echo "CSR_PREFIX     = ${CSR_PREFIX}"
echo "ROOT_CA_CONFIG = ${ROOT_CA_CONFIG}"
echo "CA_CONFIG      = ${CA_CONFIG}"
echo "HSM_CONFIG     = ${HSM_CONFIG}"
echo "CRYPTO_PROV    = ${CRYPTO_PROV}"
echo "KEY_LABEL      = ${KEY_LABEL}"
echo "BUNDLE         = ${BUNDLE}"
echo "FORCE          = ${FORCE}"
echo "SAN            = ${SAN}"
echo "ROOT_CA_CERT   = ${ROOT_CA_CERT}"
echo "ROOT_CA_KEY    = ${ROOT_CA_KEY}"
echo "CABUNDLE       = ${CABUNDLE}"

if [[ "$FLAGS" == "-D" ]]; then echo "*** hsm-tool "
    hsm-tool --version;
fi

# gen_ca {name} issues the CA certificate ${CA_PREFIX}{name} under the root
gen_ca() {
    local name="$1"
    local out="${OUT_DIR}/${CA_PREFIX}${name}"

    echo "*** generating CA cert: ${out}.pem"
    hsm-tool ${FLAGS} \
        --cfg ${HSM_CONFIG} ${CRYPTO_PROV} \
        csr gen-cert \
        --ca-config ${ROOT_CA_CONFIG} \
        --profile INFRA_CA \
        --csr-profile ${CSR_DIR}/${CA_PREFIX}${name}.yaml \
        --key-label "${KEY_LABEL}${CA_PREFIX}${name}*" \
        --ca-cert ${ROOT_CA_CERT} \
        --ca-key ${ROOT_CA_KEY} \
        --output ${out}
}

# gen_cert {name} {profile} {CA} {SAN} issues the certificate
# ${OUT_PREFIX}{name} under a CA of the infrastructure PKI, when it is
# forced or its key is not there, and appends the certificate of the CA
gen_cert() {
    local name="$1"
    local profile="$2"
    local ca="$3"
    local san="$4"
    local out="${OUT_DIR}/${OUT_PREFIX}${name}"

    if [[ "$FORCE" != "YES" && -f ${out}.key ]]; then
        return 0
    fi

    echo "*** generating ${name} cert: ${out}.pem"
    hsm-tool ${FLAGS} \
        --cfg ${HSM_CONFIG} ${CRYPTO_PROV} \
        csr gen-cert --plain-key \
        --ca-config ${CA_CONFIG} \
        --profile ${profile} \
        --ca-cert ${ca}.pem \
        --ca-key ${ca}.key \
        --csr-profile ${CSR_DIR}/${CSR_PREFIX}${name}.yaml \
        --san ${san} \
        --key-label "${KEY_LABEL}${OUT_PREFIX}${name}*" \
        --output ${out}

    cat ${ca}.pem >> ${out}.pem
}

if [[ "$ROOTCA" == "YES" && ("$FORCE" == "YES" || ! -f ${ROOT_CA_KEY}) ]]; then echo "*** generating ${ROOT_CA_CERT/.pem/''}"
    hsm-tool ${FLAGS} \
        --cfg ${HSM_CONFIG} ${CRYPTO_PROV} \
        csr gen-cert --self-sign \
        --ca-config ${ROOT_CA_CONFIG} \
        --profile ROOT \
        --csr-profile ${CSR_DIR}/${CA_PREFIX}root.yaml \
        --key-label "${KEY_LABEL}${CA_PREFIX}root*" \
        --output ${ROOT_CA_CERT/.pem/''}
fi

if [[ "$CA" == "YES" && ("$FORCE" == "YES" || ! -f ${INFRA_CA}.key) ]]; then
    gen_ca ca
    # the certificates of the previous CA no longer chain
    for name in server client jobs peer admin ra aia; do
        rm -f ${OUT_DIR}/${OUT_PREFIX}${name}.key
    done
fi

# The ECDSA CA issues the TLS server certificate of the OpenSSL servers of
# the stack (Redis, PostgreSQL). Both are ECDSA P-384: the Go 1.27 clients do
# not list ML-DSA in signature_algorithms_cert, and OpenSSL presents a
# certificate only when the algorithm its issuer signed it with is listed
# there, so a certificate of the ML-DSA CA, whatever its own key, fails the
# handshake. The ECDSA CA is signed by the ML-DSA root, and the clients
# verify the whole chain up to it.
if [[ "$ECCA" == "YES" && ("$FORCE" == "YES" || ! -f ${INFRA_EC_CA}.key) ]]; then
    gen_ca ec_ca
    # a certificate of the previous CA no longer chains
    rm -f ${OUT_DIR}/${OUT_PREFIX}store.key
fi

if [[ "$BUNDLE" == "YES" && ("$FORCE" == "YES" || ! -f ${CABUNDLE}) ]]; then
    echo "*** CA bundle: ${CABUNDLE}"
    rm -f ${CABUNDLE}
    for ca in ${INFRA_CA} ${INFRA_EC_CA}; do
        if [[ -f ${ca}.pem ]]; then
            cat ${ca}.pem >> ${CABUNDLE}
        fi
    done
fi

if [[ "$SERVER" == "YES" ]]; then
    gen_cert server server ${INFRA_CA} localhost,${SAN},${HOSTNAME}
fi

if [[ "$CLIENT" == "YES" ]]; then
    gen_cert client client ${INFRA_CA} spiffe://trustyca/client
fi

if [[ "$JOBS" == "YES" ]]; then
    gen_cert jobs client ${INFRA_CA} spiffe://trustyca/jobs
fi

if [[ "$PEERS" == "YES" ]]; then
    gen_cert admin client ${INFRA_CA} spiffe://trustyca/admin-proxy
    gen_cert peer peer ${INFRA_CA} localhost,${SAN},${HOSTNAME},spiffe://trustyca/peer
fi

# the service identities of the CA API (DESIGN.md section 10): the backend
# listener maps spiffe://trustyca/ra and spiffe://trustyca/aia to the
# trustyca-ra and trustyca-aia roles
if [[ "$RA" == "YES" ]]; then
    gen_cert ra client ${INFRA_CA} spiffe://trustyca/ra
fi

if [[ "$AIA" == "YES" ]]; then
    gen_cert aia client ${INFRA_CA} spiffe://trustyca/aia
fi

if [[ "$STORE" == "YES" ]]; then
    gen_cert store server ${INFRA_EC_CA} localhost,${SAN},${HOSTNAME}
fi

chmod 400 ${OUT_DIR}/*.key
chmod 644 ${OUT_DIR}/*.pem
