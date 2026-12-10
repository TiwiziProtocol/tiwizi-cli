# Tiwizi Protocol — CLI (`tiwizi`)

Open standards and infrastructure for verifiable volunteering and human contributions. ⵜⵉⵡⵉⵣⵉ — Founded in Morocco. Built for the world.

> **Status: v0.1.0-alpha.1 — Public Developer Preview (experimental).** Not suitable for production
> credentials, real personal data, regulated deployments or operational reliance. No independent security
> audit, legal production approval or independent interoperability verification has been completed. Use
> synthetic data and keys only.
>
> **Licence:** Apache-2.0. Copyright 2026 Jawad Benhammou. Path-level SPDX identifiers are in `REUSE.toml`;
> third-party material keeps its own licence (`THIRD_PARTY_NOTICES.md`). The licences grant no rights in
> the Tiwizi Protocol names or logos.

**Where this fits.** Installs the SDK from verified tarballs vendored from tiwizi-sdk-js and bundles the frozen context and schema from tiwizi-spec. Repository directory: [TiwiziProtocol](https://github.com/TiwiziProtocol).

`@volunteer-protocol/cli` provides the `tiwizi` command: local initialisation, validation, issuance,
export, verification (offline by default, online HTTPS only when explicitly configured), correction,
revocation and publication recovery. The package namespace is a frozen v0.1 identifier.

**Nothing is published to npm.** Build from a clone:

```bash
node scripts/verify-vendor.mjs     # vendored SDK tarballs match their PROVENANCE.json
npm ci --ignore-scripts
npm run build
./packages/cli/bin/tiwizi.js --help
```

## Dependencies

The CLI depends on the SDK packages (`@volunteer-protocol/core`, `issuer`, `verifier`, `sdk`) from
`TiwiziProtocol/tiwizi-sdk-js`. They are consumed as **verified package artifacts** vendored in
[`vendor/tiwizi-sdk-js/`](vendor/tiwizi-sdk-js/): the tarballs built at a pinned SDK commit, with
`PROVENANCE.json` recording that commit and each tarball's SHA-256, npm integrity and content digest.
`scripts/verify-vendor.mjs` checks them before installation (npm does not record integrity for local
tarballs). The coordinated release manifest in `tiwizi-conformance` pins the same commit. The bundled
JSON-LD context and JSON Schema in `packages/cli/assets` are checked against the frozen specification by
`npm run check:spec-assets`.

## Tests

```bash
npm test                 # 2 reporting unit tests
npm run test:cli         # 34 CLI integration tests; 7 real-HTTPS tests need the Linux namespace below
npm run test:installed   # the same 34 tests against the CLI installed from packed tarballs
bash scripts/run-online-acceptance.sh   # Linux + sudo: isolated network namespace, real HTTPS fixture,
                                        # runs the 34 from the repository and the 34 installed (68)
```

Command reference: the `docs` repository (CLI reference page). Evidence and counts:
[`EVIDENCE.md`](EVIDENCE.md).

## Provenance

Migrated as a clean snapshot (no development history) from the private Tiwizi development repository at
the accepted commit `d174bb56089ff102783b912cf54e697c0190cf6a`. `packages/cli` is identical to that commit
except `packages/cli/tsconfig.json`, which no longer references SDK project paths (the SDK is installed
from the vendored tarballs).

## Known limitations

- Not published to npm; build from a clone.
- Local file-based keys and state for experiments only; no key-management integration.
- Online verification uses HTTPS only when explicitly configured with an allowlist.

The project-wide list is in [KNOWN_LIMITATIONS.md](https://github.com/TiwiziProtocol/governance/blob/main/KNOWN_LIMITATIONS.md).

## Contributing

Contributions to software are made under the Developer Certificate of Origin 1.1 (`git commit -s`). External
pull requests are not accepted yet, until a Code of Conduct contact is designated and the specification patent
commitment is approved; issues and discussions are welcome. See [`CONTRIBUTING.md`](CONTRIBUTING.md) and the [governance repository](https://github.com/TiwiziProtocol/governance).

## Security

Report vulnerabilities privately through GitHub private vulnerability reporting (the repository's
**Security** tab), never in a public issue. See [`SECURITY.md`](SECURITY.md).

## Licence

Apache-2.0. Copyright 2026 Jawad Benhammou. See [`LICENSE`](LICENSE), [`NOTICE`](NOTICE)
and [`REUSE.toml`](REUSE.toml) for path-level SPDX identifiers. Third-party material keeps its own licence:
[`THIRD_PARTY_NOTICES.md`](THIRD_PARTY_NOTICES.md). Names and logos are covered by the
[trademark policy](https://github.com/TiwiziProtocol/governance/blob/main/policies/TRADEMARK_POLICY.md), not by these licences.
