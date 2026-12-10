#!/usr/bin/env bash
set -euo pipefail
if [ "$(uname -s)" != Linux ]; then echo 'Online acceptance requires a Linux network namespace' >&2; exit 1; fi
fixture_dir=$(mktemp -d)
namespace="tiwizi-acceptance-$$"
export TIWIZI_TEST_NAMESPACE="$namespace"
cleanup() {
  scripts/setup-test-network.sh destroy || true
  rm -rf "$fixture_dir"
}
trap cleanup EXIT
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$fixture_dir/ca-key.pem" -out "$fixture_dir/ca.pem" -days 1 -subj '/CN=Tiwizi Synthetic Test CA' -addext 'basicConstraints=critical,CA:TRUE' >/dev/null 2>&1
openssl req -new -newkey rsa:2048 -nodes -keyout "$fixture_dir/key.pem" -out "$fixture_dir/server.csr" -subj '/CN=tiwizi.example.org' >/dev/null 2>&1
printf 'subjectAltName=DNS:tiwizi.example.org,DNS:lifecycle.example.org,DNS:ops.example.org\nbasicConstraints=critical,CA:FALSE\nextendedKeyUsage=serverAuth\n' > "$fixture_dir/extensions.cnf"
openssl x509 -req -in "$fixture_dir/server.csr" -CA "$fixture_dir/ca.pem" -CAkey "$fixture_dir/ca-key.pem" -CAcreateserial -out "$fixture_dir/cert.pem" -days 1 -extfile "$fixture_dir/extensions.cnf" >/dev/null 2>&1
openssl req -x509 -newkey rsa:2048 -nodes -keyout "$fixture_dir/other-key.pem" -out "$fixture_dir/other-ca.pem" -days 1 -subj '/CN=Untrusted Synthetic CA' -addext 'basicConstraints=critical,CA:TRUE' >/dev/null 2>&1
chmod 755 "$fixture_dir"
chmod 644 "$fixture_dir/cert.pem" "$fixture_dir/ca.pem" "$fixture_dir/other-ca.pem"
export TIWIZI_TLS_CERT="$fixture_dir/cert.pem" TIWIZI_TLS_KEY="$fixture_dir/key.pem" TIWIZI_CA_CERT="$fixture_dir/ca.pem" TIWIZI_UNTRUSTED_CA="$fixture_dir/other-ca.pem"
# Make a self-contained public copy of built workspace packages for the verifier UID.
mkdir -p "$fixture_dir/runtime"
cp -R packages node_modules "$fixture_dir/runtime/"
chmod -R a+rX "$fixture_dir/runtime"
export TIWIZI_BIN="$fixture_dir/runtime/packages/cli/bin/tiwizi.js"
scripts/setup-test-network.sh create
sudo ip netns exec "$namespace" env PATH="$PATH" TIWIZI_TLS_CERT="$TIWIZI_TLS_CERT" TIWIZI_TLS_KEY="$TIWIZI_TLS_KEY" TIWIZI_CA_CERT="$TIWIZI_CA_CERT" TIWIZI_UNTRUSTED_CA="$TIWIZI_UNTRUSTED_CA" TIWIZI_BIN="$TIWIZI_BIN" npm run test:cli
# The HTTP API online suites (verification 18, lifecycle 16, reference operations 12) moved with the
# HTTP API to tiwizi-server, whose run-online-acceptance.sh runs them in the same kind of namespace.
TMPDIR=/tmp bash scripts/cli-test.sh
