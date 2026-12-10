# Engineering evidence — tiwizi-cli

Share of the **507** internal engineering test executions recorded at the accepted source commit
(`d174bb5`):

| Suite                                    | Command / CI job                                             | Executions |
| ---------------------------------------- | ------------------------------------------------------------ | ---------: |
| Reporting unit tests                     | `npm test` (`validate`)                                      |          2 |
| CLI integration, from the repository     | `npm run test:cli` in the namespace (`online-acceptance`)    |         34 |
| CLI integration, from installed tarballs | `scripts/cli-test.sh` in the namespace (`online-acceptance`) |         34 |
| **Total here**                           |                                                              |     **70** |

The 34 CLI tests are `cli.integration` (26), `online` (1) and `verifier-runtime` (7); 7 of them need real
HTTPS inside an isolated Linux network namespace, exactly as before the migration. The reporting tests
were `conformance/cli-reporting.test.mjs` in the monorepo.

Changes made for the split, recorded in the migration report: `scripts/cli-test.sh` copies the vendored SDK
tarballs instead of packing SDK workspaces; `scripts/run-online-acceptance.sh` no longer runs the HTTP API
online suites (they run in `tiwizi-server`); `packages/cli/tsconfig.json` drops SDK project references.
No test assertion was changed and nothing was replaced by a mock.

Limits: synthetic data only; Node 24 only; no independent security audit.
