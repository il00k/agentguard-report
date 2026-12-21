# Security

## Report a vulnerability

Open a private security advisory on this GitHub repository, or email the maintainers if you already have a contact. Describe the affected version, the request that reaches the bug, and the effect. Do not include live secrets, tokens, or exploit payloads.

We will confirm receipt and work on a fix in public once the report is specific enough to reproduce.

## Dependency updates

GitHub Dependabot manages dependency updates for this repository. [`.github/dependabot.yml`](.github/dependabot.yml) sets a weekly check for npm packages, GitHub Actions, and Docker base images. Each of the three can have up to 5 open version-update pull requests.

Dependabot waits 7 days after a release before it proposes that version. The wait is `cooldown.default-days` in `.github/dependabot.yml`. The cooldown applies to version updates only. Dependabot security updates do not wait.

Non-major updates are grouped. Production `dependencies`, development `devDependencies`, GitHub Actions, and the `Dockerfile` and `Dockerfile.local` base images each get one grouped pull request. Major updates stay ungrouped so a breaking change is reviewed on its own. The `github/codeql-action` steps are the exception. They have their own group, which includes major updates, so every step stays on one SHA.

GitHub Actions stay pinned to full commit SHAs. Each pin carries a version comment on the same line, such as `# v4.4.0`. Dependabot updates the SHA and the comment together, so `zizmor` still accepts the workflow.

## What the server accepts

The scan endpoint accepts only `https://github.com/<owner>/<repo>`. It clones that URL read-only with Git's file protocol disabled, hooks disabled, and symlinks checked out as plain files. A checkout that contains a symlink pointing outside the temp directory, or that exceeds the file and byte limits, is deleted and not scanned.

Each scanner is a separate process with a timeout, an output cap, and a restricted environment. `XAI_API_KEY` and `SENTRY_DSN` are not passed to those processes. cfgaudit is invoked with `--config /dev/null` and `--claude-version`, so a repository cannot disable rules through `.cfgaudit.yml` and the scan does not run `claude`.

Secret matches are not copied into the report. Snippets from files that look like secret stores are withheld, and the remaining snippets are redacted.

## Bring your own xAI key

A visitor can send an xAI key for one scan. The only accepted place is the `X-AgentGuard-XAI-Key` header on `POST /api/scans`. The same value in the URL or in the JSON body is refused and is not used.

A challenge key is accepted only in `X-AgentGuard-Challenge-Key`. A fix key is accepted only in `X-AgentGuard-Fix-Key`. Those values are refused in the URL and in the JSON body. Any visitor key requires `"byokRiskAccepted": true`.

The process copies the header into a lease, then deletes it from the request headers. The lease is released in a `finally` block when the run finishes, the client disconnects, the run fails, or a cap hits. **Clear key** on the scan form only empties the browser field. It does not send a request and does not release a key already held for a running scan. Scanner subprocesses do not receive the key. `XAI_API_KEY` from the server environment is a different value and is not passed to those processes either.

Our application does not write it to disk, the response, the HTML, or our own logs. We cannot control the logs of third-party hosting infrastructure. Model text that echoes the key is replaced with `[redacted]` before it is saved. Error objects are scrubbed before they are logged or sent to Sentry. Request logging in this process does not print headers. If `SENTRY_DSN` is set, Sentry events redact `x-agentguard-xai-key`, `x-agentguard-challenge-key`, `x-agentguard-fix-key`, `x-api-key`, `x-goog-api-key`, and `Authorization`. A 401 or 403 from xAI, a 429, or a failed call keeps the static-analysis report and fills the explanation from the built-in text. The client shows a fixed sentence. That sentence does not include the key.

## Challenge pass

The challenge pass is a second, advisory review of static findings. On the hosted service it runs only when a challenge key is present. Local Docker with `AGENTGUARD_GROK_CLI=1` can also run that pass through the signed-in Grok CLI when no challenge key is sent. The model call has no tools. Untrusted repository text is fenced, and a malformed verdict falls back to `uncertain` without failing the scan. The pass never hides or deletes a static finding. GPT-6.2 Sol is the preferred challenge model. Gemini 4 is the fallback.

## Local Grok CLI subscription auth

`AGENTGUARD_GROK_CLI=1` is a local-only switch. It turns on only when `AGENTGUARD_SELF_HOSTED=1` is also set, and the process refuses it when `RAILWAY_ENVIRONMENT`, `RAILWAY_PROJECT_ID`, `RAILWAY_SERVICE_ID`, `VERCEL`, `RENDER`, or `FLY_APP_NAME` is present. Hosted Railway mode stays on the single Grok Build or xAI API key on Auto. The hosted process never executes `grok`.

`grok login --device-auth` stores the subscription login in `auth.json` under the Grok home directory. The local Docker workflow keeps that file in the private named volume `agentguard-grok-home`, owned by the non-root `agentguard` user, mode `700`. The health check looks only for a readable non-empty `auth.json`. It does not read, log, or return the file contents, and it does not expose host paths.

Headless Grok is spawned with `shell: false`, an empty temporary working directory, a timeout, and an output cap. The prompt is written to a file in that directory and passed with `--prompt-file`, so a large challenge evidence block does not have to fit in one process argument. The child environment is limited to `HOME`, `PATH`, `LANG`, and `LC_ALL`, plus `GROK_HOME` when that variable is set. API keys and server secrets are not passed to the child. The process uses `--max-turns 1`, `--permission-mode dontAsk`, `--no-memory`, `--no-subagents`, `--disable-web-search`, and `--sandbox enabled`. It does not pass `--json-schema`. The working directory is never the scanned repository and never `/app`. A visitor BYOK key still takes precedence for that scan. Malformed CLI output falls back to the built-in explanation or an `uncertain` challenge verdict. Original scanner findings stay on the report.

The challenge request carries more repository text than the report card. A code finding sends the 12-line snippet. A lockfile, dependency manifest, or workflow file is sent whole when its numbered lines fit in 120,000 characters. A larger file is sent as a bounded excerpt: its first 40 lines, the finding lines, and the matched package or workflow blocks, all within the same 120,000 characters. Files that look like secret stores are withheld. A path that resolves outside the checkout is refused. Private-key blocks are redacted in the full file before an excerpt is cut. The request goes only to the provider that the challenge key belongs to.

The pass reviews at most 8 findings in one request. When a scan has more, Opengrep findings go first, one slot is held for each other engine that has findings, and the leftover slots go by severity. Findings past that cap stay on the report with an `uncertain` verdict.

A candidate patch from Claude Opus 5.5 or Codex is not a shippable change. Re-scan the repository, run tests, and review the patch by hand before using it.

The key is not placed in a Grok prompt, a queue payload, a background job argument, or a persisted structure. This process has no scan queue.

A keyed request must include `"byokRiskAccepted": true` in the JSON body. The scan form requires the matching acknowledgement checkbox before it will send a key. Use a temporary, restricted, low-balance key and revoke it after the scan, or run the tool locally.

`/api/*` responses send `Cache-Control: no-store`. Every response sends `Strict-Transport-Security: max-age=31536000; includeSubDomains`. The Content-Security-Policy stays limited to this origin. The page loads no third-party scripts.

A successful scan stores the report in process memory and sets an `agentguard_session` cookie (`HttpOnly; SameSite=Strict; Path=/`). The report URL is readable only with that cookie. The JSON, SARIF, and PDF exports use the same check. The PDF is built in memory and is not written to disk. `GET /api/reports` returns 404. **Clear** deletes the session report. Idle sessions expire after 30 minutes. The sample report is always public and uses fake synthetic example data. User scans stay session-only.

A run stops at 120 seconds. The Grok call stops at 20 seconds. The server sends at most 8 findings in 1 Grok request. One address can start 4 of these scans in 1 hour.

The cap counts every scan that carries a key, whether or not Grok is called, including a repository with zero findings. On Railway the address is the client IP Railway's proxy sets in `X-Real-IP`, and only when the request carries `X-Railway-Edge` or `X-Railway-Request-Id`. If `X-Real-IP` is missing, the process uses a single-hop `X-Forwarded-For`, or the rightmost hop when the header has more than one address, so a client-supplied prefix cannot choose the bucket. A caller that omits those edge headers is keyed by the socket address. Outside Railway the address is the socket remote address, with an IPv4-mapped IPv6 prefix removed, and forwarded headers are ignored. The cap is in process memory. It counts scans that pass the URL check and start, and it does not count a scan that was refused because the server was already at its concurrency limit. A scan without the header does not use this cap.

## Your use

Scan repositories you are allowed to read. The tool does not authenticate to GitHub and cannot see private repositories. Do not point it at a host other than `github.com`.
