#!/usr/bin/env bash
# =====================================================================
#  Laboratory Work No. 5 (option 2) - PKI and digital signatures with OpenSSL
#
#  ./pki.sh init-ca                         create the root CA (RSA 4096, self-signed, 3650 days)
#  ./pki.sh issue  <user>                   user's RSA 2048 key + certificate signed by the CA (365 days)
#  ./pki.sh revoke <user>                   revoke the user's certificate and publish a new CRL
#  ./pki.sh sign   <user> <file>            sign a file with the user's private key (SHA-256)
#  ./pki.sh verify <user> <file>            verify the certificate (CA + CRL) and the signature
#  ./pki.sh list                            show the CA database (V = valid, R = revoked)
# =====================================================================
set -euo pipefail

PKI_DIR="${PKI_DIR:-./pki}"
CA_DIR="$PKI_DIR/ca"
USERS_DIR="$PKI_DIR/users"
CONF="$CA_DIR/openssl.cnf"

die() { echo "Error: $*" >&2; exit 1; }
need_ca() { [[ -f "$CA_DIR/ca.crt" ]] || die "the CA does not exist, run: $0 init-ca"; }

write_config() {
cat > "$CONF" <<EOF
[ ca ]
default_ca = CA_default

[ CA_default ]
dir               = $CA_DIR
database          = \$dir/index.txt
serial            = \$dir/serial
crlnumber         = \$dir/crlnumber
new_certs_dir     = \$dir/newcerts
certificate       = \$dir/ca.crt
private_key       = \$dir/private/ca.key
crl               = \$dir/crl.pem
default_md        = sha256
default_days      = 365
default_crl_days  = 30
policy            = policy_loose
unique_subject    = no
copy_extensions   = none

[ policy_loose ]
countryName             = optional
organizationName        = optional
commonName              = supplied

[ req ]
distinguished_name = req_dn
prompt             = no
[ req_dn ]
CN = placeholder

[ v3_ca ]
basicConstraints       = critical, CA:true
keyUsage               = critical, keyCertSign, cRLSign
subjectKeyIdentifier   = hash

[ usr_cert ]
basicConstraints       = CA:false
keyUsage               = critical, digitalSignature, nonRepudiation
subjectKeyIdentifier   = hash
authorityKeyIdentifier = keyid
EOF
}

init_ca() {
    [[ -f "$CA_DIR/ca.crt" ]] && die "the CA already exists in $CA_DIR"
    mkdir -p "$CA_DIR"/{private,newcerts} "$USERS_DIR"
    chmod 700 "$CA_DIR/private"
    touch "$CA_DIR/index.txt"
    echo 1000 > "$CA_DIR/serial"
    echo 1000 > "$CA_DIR/crlnumber"
    write_config

    echo "[1] Generating the root private key (RSA 4096 bits)..."
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:4096 -out "$CA_DIR/private/ca.key"
    chmod 600 "$CA_DIR/private/ca.key"

    echo "[2] Creating the self-signed CA certificate (valid 3650 days)..."
    openssl req -config "$CONF" -new -x509 -key "$CA_DIR/private/ca.key" -sha256 -days 3650 \
        -subj "/C=MD/O=UTM Lab PKI/CN=UTM Lab Root CA" -extensions v3_ca -out "$CA_DIR/ca.crt"

    echo "[3] Publishing an empty CRL..."
    openssl ca -config "$CONF" -gencrl -out "$CA_DIR/crl.pem" 2>/dev/null

    openssl x509 -in "$CA_DIR/ca.crt" -noout -subject -issuer -dates
    openssl x509 -in "$CA_DIR/ca.crt" -noout -text | grep "Public-Key"
    echo "CA ready: $CA_DIR/ca.crt"
}

issue() {
    need_ca
    local user="${1:?user name required}" dir="$USERS_DIR/$1"
    [[ -f "$dir/$user.crt" ]] && die "user '$user' already has a certificate"
    mkdir -p "$dir"

    echo "[1] Generating the private key of '$user' (RSA 2048 bits)..."
    openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out "$dir/$user.key"
    chmod 600 "$dir/$user.key"

    echo "[2] Creating the certificate signing request (CSR)..."
    openssl req -new -key "$dir/$user.key" -subj "/C=MD/O=UTM Lab PKI/CN=$user" -out "$dir/$user.csr"

    echo "[3] The CA signs the request -> certificate valid 365 days..."
    openssl ca -config "$CONF" -batch -extensions usr_cert -days 365 \
        -in "$dir/$user.csr" -out "$dir/$user.crt" 2>/dev/null

    openssl x509 -in "$dir/$user.crt" -noout -subject -issuer -serial -dates
    openssl verify -CAfile "$CA_DIR/ca.crt" "$dir/$user.crt"
}

revoke() {
    need_ca
    local user="${1:?user name required}" dir="$USERS_DIR/$1"
    [[ -f "$dir/$user.crt" ]] || die "user '$user' has no certificate"
    echo "[1] Revoking the certificate of '$user'..."
    openssl ca -config "$CONF" -revoke "$dir/$user.crt" -crl_reason keyCompromise 2>/dev/null
    echo "[2] Generating the new certificate revocation list (CRL)..."
    openssl ca -config "$CONF" -gencrl -out "$CA_DIR/crl.pem" 2>/dev/null
    openssl crl -in "$CA_DIR/crl.pem" -noout -text | sed -n '/Revoked Certificates/,$p' | head -8
}

sign() {
    local user="${1:?user name required}" file="${2:?file required}" dir="$USERS_DIR/$1"
    [[ -f "$dir/$user.key" ]] || die "user '$user' has no private key"
    [[ -f "$file" ]] || die "file '$file' not found"
    echo "Signing '$file' with the private key of '$user' (SHA-256 + RSA)..."
    openssl dgst -sha256 -sign "$dir/$user.key" -out "$file.$user.sig" "$file"
    echo "SHA-256 of the file: $(openssl dgst -sha256 -r "$file" | cut -d' ' -f1)"
    echo "Signature saved to $file.$user.sig ($(wc -c < "$file.$user.sig") bytes)"
}

verify() {
    need_ca
    local user="${1:?user name required}" file="${2:?file required}" dir="$USERS_DIR/$1"
    local sig="$file.$user.sig"
    [[ -f "$sig" ]] || die "signature '$sig' not found"

    echo "[1] Checking the certificate of '$user' against the CA and the CRL..."
    if ! openssl verify -crl_check -CAfile "$CA_DIR/ca.crt" -CRLfile "$CA_DIR/crl.pem" "$dir/$user.crt"; then
        echo "RESULT: certificate NOT valid (revoked or not issued by this CA) -> signature rejected"
        return 1
    fi
    echo "[2] Extracting the public key from the certificate..."
    openssl x509 -in "$dir/$user.crt" -pubkey -noout > "$dir/$user.pub"
    echo "[3] Verifying the signature..."
    if openssl dgst -sha256 -verify "$dir/$user.pub" -signature "$sig" "$file"; then
        echo "RESULT: signature VALID"
    else
        echo "RESULT: signature INVALID (the file was modified or signed by someone else)"
        return 1
    fi
}

list() { need_ca; echo "Status  Expires        Serial  Subject"; cat "$CA_DIR/index.txt"; }

case "${1:-}" in
    init-ca) init_ca ;;
    issue)   issue "${2:-}" ;;
    revoke)  revoke "${2:-}" ;;
    sign)    sign "${2:-}" "${3:-}" ;;
    verify)  verify "${2:-}" "${3:-}" ;;
    list)    list ;;
    *) sed -n '3,10p' "$0" | sed 's/^# //'; exit 1 ;;
esac
