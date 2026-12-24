# Contributing

## Run the app

Install Node.js 22.13 or newer and pnpm 10.

```bash
pnpm install
pnpm typecheck
pnpm lint
pnpm test
pnpm test:e2e
pnpm start
```

`pnpm test:e2e` is the Playwright click-through. It opens the synthetic sample report, which is built from fake example data in memory. Install Chromium once with `pnpm exec playwright install chromium`.

`pnpm start` listens on port 8080. Open http://127.0.0.1:8080. The landing page keeps **Bring your own keys** above the scan-flow diagram and the expandable feature cards. Hosted mode asks for one Grok Build or xAI key on Auto. Set `AGENTGUARD_SELF_HOSTED=1` to show model ID fields. Local Grok subscription auth is a separate opt-in: `docker compose -f docker-compose.local.yml` plus `AGENTGUARD_GROK_CLI=1`. That path is blocked on Railway and other hosted platforms. See [README.md](README.md#local-grok-subscription-auth).

Scanner binaries are optional for the unit tests. Install them when you want a fixture scan to exercise every engine:

```bash
./scripts/install-engines.sh --prefix "${HOME}/.local"
export PATH="${HOME}/.local/bin:${PATH}"
AGENTGUARD_REQUIRE_ENGINES=1 pnpm test
```

The script checks SHA-256 digests for cfgaudit 1.24.0, zizmor 1.33.1, actionlint 1.7.12, Opengrep 2.1.0, and Trivy 0.77.0. `shellcheck` comes from the OS package manager. Set `XAI_API_KEY` when you want Grok explanations. Without it, each finding uses the deterministic explanation. A visitor can pass a key for one scan in the `X-AgentGuard-XAI-Key` header. A challenge key uses `X-AgentGuard-Challenge-Key`, and a fix key uses `X-AgentGuard-Fix-Key`. Our application does not write that key to disk, the response, the HTML, or our own logs. We cannot control the logs of third-party hosting infrastructure. See [SECURITY.md](SECURITY.md).

## Dependency updates

GitHub Dependabot opens the dependency pull requests from [`.github/dependabot.yml`](.github/dependabot.yml). Read [SECURITY.md](SECURITY.md#dependency-updates) for the 7-day cooldown and the grouping rules.

Review a grouped non-major pull request as one change. Review each major update on its own pull request. `github/codeql-action` updates arrive in their own group, majors included. Keep every GitHub Actions `uses:` value on a full commit SHA, and keep the version comment beside that SHA.

## Add a scanner

1. Add a file under `src/scanners/` that exports a `ScannerPlugin`.
2. Run the binary with `runEngine` or `runIsolated`. Pass an argument array. Do not build a shell command.
3. Parse JSON or SARIF into `RawFinding` values.
4. Register the plugin in `src/scanners/registry.ts`.
5. Map its rule ids in `src/domain/owasp.ts` when the default engine tags are too coarse.
6. Add a planted file to the runtime generator in `src/scan/fixture.ts` and assert the rule id in `test/fixture-scan.test.ts`.

Bandit and gosec fit this shape. They do not need a change to the normalizer, the store, or the report page.

## Add a code rule

Put an original rule under `rules/`. Give it `agentguard-top10`, `signal` (`high-signal` or `audit`), and `fix` metadata. Add `agentguard-llm` and `agentguard-mcp` only when the rule is about AI-agent, LLM, or MCP files or code. Do not copy rules from `semgrep-rules` or `opengrep-rules`.

## Reports

A GitHub scan is kept in the owning browser session at `owner--repo`. Scanning again in that browser replaces the previous session report. **Clear** deletes it. The sample report uses `.sample--planted-agent`, which cannot collide with a GitHub owner. It is always seeded from synthetic example data. The page labels that data as fake.

A report exports as JSON, SARIF, or PDF from `/api/reports/<id>/export.<kind>`. Each export uses the same session check as the report. `src/domain/sarif-export.ts` and `src/domain/pdf-export.ts` take a `Report` and return the export. They do not read the store or the request. The PDF is built in memory with the DejaVu fonts in `fonts/`. A character those fonts lack prints as `�` instead of failing the export. `test/pdf-export.test.ts` reads the PDF text with `unpdf`, so CI does not need `pdftotext`.
