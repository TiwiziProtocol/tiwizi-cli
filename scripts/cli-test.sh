#!/usr/bin/env bash
set -euo pipefail
if [ ! -f "packages/cli/tests/cli.integration.test.mjs" ]; then echo "ERROR: cli integration test missing" >&2; exit 1; fi
DIR=$(mktemp -d)
trap 'rm -rf "$DIR"' EXIT
echo "Packing to $DIR"
# SDK packages: the verified tarballs vendored from tiwizi-sdk-js (checked against PROVENANCE.json first).
node scripts/verify-vendor.mjs >/dev/null
cp vendor/tiwizi-sdk-js/volunteer-protocol-*.tgz "$DIR/"
npm pack --workspace=@volunteer-protocol/cli --pack-destination="$DIR" >/dev/null
mkdir -p "$DIR/cli-consumer"
cat > "$DIR/cli-consumer/package.json" <<JSON
{
  "name": "cli-consumer-test",
  "private": true,
  "type": "module",
  "dependencies": {
    "@volunteer-protocol/cli": "file:../volunteer-protocol-cli-0.1.0.tgz",
    "@volunteer-protocol/core": "file:../volunteer-protocol-core-0.1.0.tgz",
    "@volunteer-protocol/issuer": "file:../volunteer-protocol-issuer-0.1.0.tgz",
    "@volunteer-protocol/verifier": "file:../volunteer-protocol-verifier-0.1.0.tgz",
    "@volunteer-protocol/sdk": "file:../volunteer-protocol-sdk-0.1.0.tgz"
  }
}
JSON
cp -r packages/cli/tests "$DIR/cli-consumer/tests"
mkdir -p "$DIR/cli-consumer/tests/fixtures"
cp tests/fixtures/https-issuer.mjs "$DIR/cli-consumer/tests/fixtures/"
chmod 755 "$DIR" "$DIR/cli-consumer"
cd "$DIR/cli-consumer"
cp "$OLDPWD/scripts/cli-consumer-package-lock.json" ./package-lock.json
npm ci --ignore-scripts
echo "Running CLI via npm bin (tiwizi) — isolated"
./node_modules/.bin/tiwizi --help >/dev/null
echo "Running CLI tests via tarball bin"
if [ -n "${TIWIZI_TEST_NAMESPACE:-}" ]; then
  sudo ip netns exec "$TIWIZI_TEST_NAMESPACE" env PATH="$PATH" TIWIZI_TLS_CERT="$TIWIZI_TLS_CERT" TIWIZI_TLS_KEY="$TIWIZI_TLS_KEY" TIWIZI_CA_CERT="$TIWIZI_CA_CERT" TIWIZI_UNTRUSTED_CA="$TIWIZI_UNTRUSTED_CA" TIWIZI_BIN="$(pwd)/node_modules/.bin/tiwizi" TIWIZI_ASSETS="$(pwd)/node_modules/@volunteer-protocol/cli/assets" TIWIZI_FIXTURE_SCRIPT="$(pwd)/tests/fixtures/https-issuer.mjs" node --test tests/cli.integration.test.mjs tests/online.test.mjs tests/verifier-runtime.test.mjs
else
  TIWIZI_BIN="$(pwd)/node_modules/.bin/tiwizi" TIWIZI_ASSETS="$(pwd)/node_modules/@volunteer-protocol/cli/assets" TIWIZI_FIXTURE_SCRIPT="$(pwd)/tests/fixtures/https-issuer.mjs" node --test tests/cli.integration.test.mjs tests/online.test.mjs tests/verifier-runtime.test.mjs
fi
echo "CLI isolated tests passed"
