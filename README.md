# AgentGuard Report

Before you clone, fork, or open an untrusted GitHub repo in Claude Code, Cursor, or Codex—paste its URL to statically audit the full repo-open, CI, and code attack surface (agent configs & skills, GitHub Actions workflows, shell scripts, dependencies/IaC/secrets, and code) in one Grok-explained report.

**Live demo:** [agentguard-report-production.up.railway.app](https://agentguard-report-production.up.railway.app). Paste a public GitHub URL, or open the sample report built from fake example data.

The report lives only in the browser session that ran the scan. `/report/<owner>--<repo>` works in that session. **Clear** deletes the session report. A copied URL does not open the report in another browser.

## Screenshots

Landing page and a sample report. The sample is built from clearly fake synthetic example data in memory. It is not a scan of a real repository.

![Landing page with the scan form, Bring your own keys, the scan-flow diagram, and expandable feature cards](docs/screenshots/landing.png)

![Report page with severity, engine status, and an expanded finding](docs/screenshots/report.png)

## Quickstart

Requirements: Node.js 22.13 or newer, pnpm 10, and `git`.

```bash
pnpm install
pnpm start
```

Open http://127.0.0.1:8080 and paste a public repository URL. The landing page always links to the sample report. That sample uses fake synthetic example data.

The landing page keeps **Bring your own keys** on the scan form. Below that form, a scan-flow diagram shows `6 static engines`, then `Unified SARIF 2.1.0`, then `Advisory challenge-agent pass`, then `Fix-and-review loop`. Expandable cards explain hosted Auto, self-hosted model IDs, why the stack is built this way, how agent switching works, and how the six engines run.

Install the scanners when you want more than a skipped-engine report:

```bash
./scripts/install-engines.sh --prefix "${HOME}/.local"
export PATH="${HOME}/.local/bin:${PATH}"
```

`shellcheck` is installed by your OS packages. The script installs cfgaudit 1.24.0, zizmor 1.33.1, actionlint 1.7.12, Opengrep 2.1.0, and Trivy 0.77.0 after checking their SHA-256 digests.

Set `XAI_API_KEY` to fill explanations from the xAI Grok API. The model defaults to `grok-4.7` and can be changed with `XAI_MODEL`. A retired slug such as `grok-4-fast` is remapped to that default. With no key, the report uses a deterministic explanation that still names the file, the line, the OWASP categories that apply, and a concrete fix.

## Bring your own xAI key

On the hosted scan form, open **Bring your own keys** and paste a Grok Build or xAI API key. Leave model selection on Auto. Grok picks the models under the hood. The same key writes explanations and runs the advisory challenge pass. Leave the field blank when you want the server key, or the built-in explanation if the server has no key.

Self-hosted Docker deployments set `AGENTGUARD_SELF_HOSTED=1`. That form shows model ID fields, a challenge provider, and optional challenge and fix keys. `XAI_MODEL`, `AGENTGUARD_CHALLENGE_PROVIDER`, `AGENTGUARD_CHALLENGE_MODEL`, and `AGENTGUARD_FIX_MODEL` set the defaults. A self-hoster can type a newer model ID when a better model ships.

Local Docker can also use an existing Grok subscription through the official Grok Build CLI. That path needs both `AGENTGUARD_SELF_HOSTED=1` and `AGENTGUARD_GROK_CLI=1`, and it stays off on Railway and other hosted platforms. After `grok login --device-auth`, a scan with no visitor key and no `XAI_API_KEY` can write explanations and run the advisory challenge pass through headless `grok -p`. A visitor BYOK key still wins for that scan. This uses the signed-in Grok plan. It does not create a new paid API and it does not need an xAI API key.

The browser sends the key only in the `X-AgentGuard-XAI-Key` request header for that one `POST /api/scans`. The field is a password input with `autocomplete="off"` and `spellcheck="false"`. **Clear key** empties the field in the browser and does not contact the server. The page also clears the field when the request is sent. The page does not write the key to `localStorage`, `sessionStorage`, or cookies.

The server keeps the key in memory for that run. A `finally` block drops the reference when the run finishes, fails, the browser disconnects, or hits a cap. Our application does not write it to disk, the response, the HTML, or our own logs. We cannot control the logs of third-party hosting infrastructure. A rejected, rate-limited, or unfinished xAI call still saves the report and uses the built-in explanation. The page says so. The key is not in that sentence.

A keyed scan requires the acknowledgement checkbox. The browser will not send a key until that box is ticked, and `POST /api/scans` rejects a keyed request whose JSON body does not set `byokRiskAccepted` to `true`. Use a temporary, restricted, low-balance key and revoke it after the scan, or run the tool locally.

A run stops at 120 seconds. The Grok call stops at 20 seconds. The server sends at most 8 findings in 1 Grok request. One address can start 4 of these scans in 1 hour. The cap counts every scan that carries a key, including a repository with zero findings and a scan that never calls Grok. On Railway the address is the client IP Railway's proxy sets in `X-Real-IP`, and only when the request carries `X-Railway-Edge` or `X-Railway-Request-Id`. If `X-Real-IP` is missing, the process uses a single-hop `X-Forwarded-For`, or the rightmost hop when the header has more than one address, so a client-supplied prefix cannot choose the bucket. A caller that omits those edge headers is keyed by the socket address. Outside Railway the address is the socket remote address, and forwarded headers are ignored.

Use a throwaway key: create a dedicated xAI key for the scan, give it a short expiry or revoke it afterward, fund the team with a small prepaid balance and turn off auto top-up, and restrict the key to the chat endpoint and model you need.

## Challenge pass and remediation roles

After the six engines run and findings are normalized, an optional challenge pass can re-read each finding against evidence from the scanned repository. It looks for unreachable code, dummy or test secrets, unreachable workflow triggers, and other benign patterns. On the hosted service, the visitor's Grok Build / xAI key also runs the challenge pass, with Grok / xAI as the provider and `grok-4.7` as the default Auto model (`XAI_MODEL` changes it). The hosted form does not ask for a separate challenge key. On self-hosted Docker (`AGENTGUARD_SELF_HOSTED=1`), the default challenge model is GPT-6.2 Sol (`gpt-6.2-sol`) over the OpenAI-compatible API, and Gemini 4 (`gemini-4-neon`) or Grok / xAI can be chosen instead. Local Docker with Grok CLI auth can run the same advisory pass with no challenge key.

When the challenge pass does not run, or it is rejected, rate-limited, unfinished, or only partly answered, the report shows one banner at the top that says the findings were not verified or cleared. A partial reply says how many of the findings were reviewed, as "N of M". Individual finding cards do not repeat an "Uncertain / unavailable" error. A skipped, failed, or timed-out scanner still appears as incomplete coverage. A scan with no findings skips the challenge pass and says that this is not an all-clear.

The evidence depends on the file:

- A code finding gets the same 12-line window as the report card.
- A lockfile or dependency manifest, such as `pnpm-lock.yaml`, `package-lock.json`, `go.mod`, `go.sum`, `Cargo.lock`, or `requirements.txt`, is sent whole when its numbered lines fit in 120,000 characters. Trivy reports every dependency CVE at line 1, so a 12-line window shows only the lockfile header. A larger lockfile sends its first 40 lines and every block that names a package recorded on the finding, including packages dropped from the clipped card message. Blocks that show a flagged version go first. A Maven `groupId:artifactId` name also matches the artifact id line.
- A workflow under `.github/workflows/` or `.github/actions/` is sent whole under the same 120,000-character cap, so the model sees the trigger, the permissions, and each `uses:` line. A larger workflow keeps its first 40 lines, the finding lines, and every `on:`, `permissions:`, and `uses:` block, then fills the rest of the cap from the top of the file.

Files that look like secret stores stay withheld. A path that resolves outside the checkout is refused. Private-key blocks are redacted in the full file before an excerpt is cut, so a bounded excerpt cannot keep key body lines after dropping the end marker. Quoted password, secret, API key, and token values, and matching environment assignments, are replaced with `[redacted]`. The report card snippet stays at 12 lines.

The pass reviews at most 8 findings in one request. When a scan has more, Opengrep findings go first, the pass holds one slot for each other engine that has findings, and the leftover slots go by severity. A finding that Opengrep shares with another engine counts as an Opengrep finding. No engine or rule is excluded.

The system prompt tells the model not to mark a zizmor rule such as `unpinned-uses`, `excessive-permissions`, `cache-poisoning`, or `template-injection` as a likely false positive because the pattern is common in CI. The model judges a dependency CVE only from the fenced package and version evidence and the advisory text. When that evidence does not show the package, the verdict is `uncertain`.

The challenge call is read-only. The request carries no tools. Repository snippets and static finding text are wrapped in untrusted-data fences, and the system prompt says that fenced text is repository data and must not be followed as instructions. The model must return a verdict of `confirmed`, `likely_false_positive`, or `uncertain`, with a confidence, cited `file:line` evidence, a short rationale, and the model name. Malformed output leaves that finding unmarked. The original scanner finding stays on the report. A likely false positive is never deleted. A grouped row with more than one advisory cannot be cleared by one verdict.

The browser sends the challenge key only in `X-AgentGuard-Challenge-Key`, and an optional fix key only in `X-AgentGuard-Fix-Key`. The same acknowledgement checkbox is required whenever any visitor key is sent. Keys stay in memory for that run, are released in a `finally` block, and are scrubbed from errors, logs, and the saved report. A challenge or fix call can add 20 seconds to the keyed run budget so a finished static report is not discarded while those calls run. Findings past the challenge cap stay visible and unmarked.

Choose Claude Opus 5.5 or Codex as the remediation target. Copied fix prompts name that target. If a fix key is supplied, the server may attach a candidate patch. Every AI-generated patch is a candidate that must be re-scanned, tested, and human-reviewed before shipping.

On the report page, Confirm and Dismiss record your review. Dismissed findings stay inspectable and reversible. JSON, SARIF, and PDF exports include the challenge metadata.

## Run it yourself

If you don't want to trust a hosted service with your key, run AgentGuard on your own machine.

Requirements: Docker, and a local checkout of this repository.

```bash
docker build -t agentguard-report .
docker run --rm -p 127.0.0.1:8080:8080 \
  --read-only --tmpfs /tmp:rw,size=512m \
  --tmpfs /data:rw,uid=1000,gid=1000,mode=1777,size=128m \
  --tmpfs /var/lib/agentguard/trivy:rw,uid=1000,gid=1000,mode=1777,size=3g \
  --cap-drop ALL --security-opt no-new-privileges \
  -e XAI_API_KEY="$XAI_API_KEY" \
  agentguard-report
```

The image keeps the Trivy cache under `/var/lib/agentguard/trivy`. `/data` remains available for that cache when `AGENTGUARD_DATA` points there. Those paths, and `/tmp` for clone work, need the tmpfs mounts above when the root filesystem is read-only. The sizes leave room for a 50 MB checkout plus Git metadata, and for the Trivy database written at startup. User reports stay in process memory. Open http://127.0.0.1:8080.

Practices:

- Run in a container with a read-only filesystem and all capabilities dropped.
- Pass the key as an environment variable for that run only. Don't bake it into the image, commit it, or mount it from a shared file.
- Bind to localhost, and keep the container off your internal network.
- Delete or disable the key afterward.

`XAI_API_KEY` is optional. Leave it unset to use the built-in explanation, or paste a visitor key in the form for one scan.

### Local Grok subscription auth

The production `Dockerfile` stays the Railway image and does not install the Grok CLI. For a local container that can use your existing Grok plan:

```bash
docker compose -f docker-compose.local.yml build
docker compose -f docker-compose.local.yml run --rm agentguard grok login --device-auth
docker compose -f docker-compose.local.yml up
```

The local image sets `AGENTGUARD_SELF_HOSTED=1` and `AGENTGUARD_GROK_CLI=1`. Login writes `auth.json` into the private named volume `agentguard-grok-home`, mounted at `/home/agentguard/.grok` with mode `700`. That volume is not a host bind mount. Rebuilds keep the login. Open http://127.0.0.1:8080. Leave the key fields blank to use the signed-in CLI. A pasted visitor key still takes precedence for that scan.

Headless `grok -p` runs in an empty temporary directory, with tools, memory, subagents, and web search turned off, `--sandbox enabled`, and a child environment that does not include API keys. The CLI working directory is never the scanned repository.

That one Grok request writes the impact and the fix on each finding it sees. **Copy fix prompt** uses that fix. The next scan does not receive the key. `AGENTGUARD_DISABLE_GROK=1` skips the server key only. A visitor key is still used for that run.

Each finding has **Copy fix prompt**. That copies a prompt you can paste into Cursor, Claude Code, Codex, or Grok Build. It names the file and line, why the finding matters, the OWASP categories, and the steps to fix it, including a regression test. The prompt also says that every AI-generated patch is a candidate that must be re-scanned, tested, and human-reviewed before shipping. **Copy all fixes as agent prompt** does the same for the findings you are currently looking at, highest severity first.

Set `SENTRY_DSN` to send server errors to Sentry. Leave it unset and the process does not contact Sentry.

A container build is in the `Dockerfile`. It installs the same pinned binaries, keeps the Apache license files under `/usr/local/share/agentguard/licenses`, and listens on port 8080. The read-only localhost command is in [Run it yourself](#run-it-yourself).

## Architecture

```text
public GitHub URL
        │
        ▼
URL boundary ── clone into a temp directory (read-only, size-capped)
        │
        ▼
ScannerPlugin × 6, each an isolated subprocess
        │
        ▼
SARIF or JSON ── normalizer (dedupe) ── OWASP tags ── Grok or fallback
        │
        ▼
optional challenge pass ── advisory verdict beside each finding
        │
        ▼
in-memory session report ── /report/<id>
```

`ScannerPlugin` is the only way an engine enters the process. `runIsolated` spawns the binary with `shell: false`, a timeout, an output cap, Linux `prlimit` when it is present, and an environment that does not include API keys. A missing binary becomes `skipped` on that engine. The rest of the scan still finishes.

| Surface | Engine | Output |
| --- | --- | --- |
| Agent configs and skills | cfgaudit 1.24.0 | JSON |
| GitHub Actions security | zizmor | SARIF |
| Workflow syntax | actionlint | JSON |
| Code and LLM sinks | Opengrep plus `rules/agentguard.yml` | JSON |
| Dependencies, IaC, secrets | Trivy | JSON |
| Shell scripts | shellcheck | JSON |

cfgaudit is the unmodified release binary. The scan passes `--config /dev/null --claude-version 2.1.148`, so a cloned `.cfgaudit.yml` cannot turn rules off and the binary does not invoke `claude`.

Trivy uses `TRIVY_CACHE_DIR`. The server refreshes that vulnerability database on startup when it is missing or older than a day, and each scan passes `--skip-db-update`. If the database is missing, Trivy still runs misconfiguration and secret checks and the engine detail says CVE checks were skipped.

Findings that share a file, a starting line, the same primary OWASP Top 10 category, and the same LLM tag become one card. The card keeps every engine and rule id. Every finding is tagged with OWASP Top 10 2021. OWASP LLM Top 10 2025 and OWASP MCP Top 10 2025 tags are attached only when the finding itself involves AI-agent, LLM, or MCP files or code. A scan of a repository with no AI-agent config files shows **No AI-agent config files found**.

Dependency advisories from the same lockfile stay on one grouped card. The card shows the advisory count and, when they differ, the unique ID count. Expanding it lists each retained advisory with its own ID, package, version, severity, title, description, and fix. A lockfile keeps up to 2,000 advisories. Anything past that limit is stated on the card, in JSON, in the PDF, and in SARIF.

Each finding is marked **High-signal** or **Audit**. Critical and high findings are high-signal. Low and info findings are audit, even when the text mentions a command. Medium findings are high-signal only when the rule, title, or message matches a vulnerability pattern or an auth term. Actionlint credential and untrusted-input findings are high-signal. Other actionlint findings are audit. The report lists high-signal findings first. When the report hits the 400-finding cap, higher severity is kept before signal.

User reports stay in process memory for the owning session and expire after 30 minutes of idle time. **Clear** deletes the session report. Export JSON, SARIF, or PDF from the report page in that same browser session. The sample report is always public. It uses fake synthetic example data and is not a scan of a real repository. User scans stay session-only.

**Download PDF** is a report you can read offline or attach to a ticket. The first page has the repository, commit, scan time, risk, severity and OWASP counts, and engine coverage. Each finding follows, critical first, with its rule, location, OWASP tags, challenge verdict, and fix steps. The server builds the PDF in memory for each request and does not write it to disk. The sample PDF says on every page that it uses fake example data.

## How this differs from cfgaudit

[cfgaudit](https://github.com/cfgaudit/cfgaudit) is an offline CLI, a Docker image, and a GitHub Action. Its site, [cfgaudit.github.io](https://cfgaudit.github.io/), is documentation. It does not host a scanner.

AgentGuard Report runs that same cfgaudit binary as one engine. The other engines cover GitHub Actions, shell, dependencies, IaC, secrets, and code-level sinks, including model-output sinks. You do not install the stack to ask for a report. The report URL stays on `owner--repo` for the browser session that owns the cookie. The OWASP tags are one vocabulary across engines. Each card has a plain-English impact and a suggested fix, from Grok when `XAI_API_KEY` is set and from the rule text otherwise.

## Rules

Rules under `rules/` are original YAML written for this repository and covered by the MIT license. They are not `semgrep-rules` and they are not Commons Clause `opengrep-rules`. The pack looks for remote install scripts, `eval` and `exec`, shell injection, server-side request sinks, prompt-injection text in agent instruction files, and model output passed to a shell or `Function`. Additional original rules cover Ruby/Rails, JavaScript/TypeScript, Python, and Go sinks such as SQL interpolation, command execution, XSS, unsafe deserialization, weak hashes, path traversal, TLS verification skips, and hardcoded secrets. Each rule records a signal tier of `high-signal` or `audit`.

`agentguard.js-ssrf-fetch` skips a `fetch` whose URL starts with a literal same-origin path, such as `` fetch(`/api/reports/${encodeURIComponent(id)}`) `` or `fetch('/api/' + id)`. A URL that starts with `//`, `/\`, `` `/${...}` ``, or `'/' + value` can reach another host, so the rule still flags it.

## Development

```bash
pnpm typecheck
pnpm lint
pnpm test
pnpm test:e2e
```

`pnpm test:e2e` starts the app and clicks through the landing page and the synthetic sample report in Chromium. Install the scanner binaries when you want fixture scans to exercise every engine. The first run also installs the Playwright browser with `pnpm exec playwright install chromium`.

`AGENTGUARD_REQUIRE_ENGINES=1 pnpm test` fails when a v1 binary is missing. The planted tree is generated into a temporary directory at runtime. It includes a `.cfgaudit.yml` that tries to disable rules. The fixture test expects cfgaudit to report them anyway.

See [CONTRIBUTING.md](CONTRIBUTING.md) for the plugin steps.

## Built with Grok Build

AgentGuard Report was built and shipped end-to-end with Grok Build cloud agents and Grok Bot. Grok also writes the plain-English explanation and fix for each finding, and runs the advisory challenge pass.

## License

This repository is MIT. See [LICENSE](LICENSE).

The scanner binaries are separate programs and keep their own licenses:

| Binary | License | In this repo |
| --- | --- | --- |
| cfgaudit | Apache-2.0 | [third_party/cfgaudit/LICENSE](third_party/cfgaudit/LICENSE). The v1.24.0 tag does not ship a NOTICE file. |
| Trivy | Apache-2.0 | [third_party/trivy/LICENSE](third_party/trivy/LICENSE) and [NOTICE](third_party/trivy/NOTICE) |
| zizmor, actionlint | MIT | upstream release |
| Opengrep | LGPL-2.1 | unmodified binary, run as a separate process |
| shellcheck | GPL-3.0 | OS package, separate process |

The PDF export uses pdfkit and fontkit, both MIT. It bundles DejaVu Sans, Sans Bold, and Sans Mono 2.37 under `fonts/`, so the image needs no system fonts. Their license is in [fonts/LICENSE](fonts/LICENSE).
