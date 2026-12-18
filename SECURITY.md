# Security

## Report a vulnerability

Open a private security advisory on this GitHub repository, or email the maintainers if you already have a contact. Describe the affected version, the request that reaches the bug, and the effect. Do not include live secrets, tokens, or exploit payloads.

We will confirm receipt and work on a fix in public once the report is specific enough to reproduce.

## What the server accepts

The scan endpoint accepts only `https://github.com/<owner>/<repo>`. It clones that URL read-only with Git's file protocol disabled, hooks disabled, and symlinks checked out as plain files. A checkout that contains a symlink pointing outside the temp directory, or that exceeds the file and byte limits, is deleted and not scanned.

Each scanner is a separate process with a timeout, an output cap, and a restricted environment. `XAI_API_KEY` and `SENTRY_DSN` are not passed to those processes. cfgaudit is invoked with `--config /dev/null` and `--claude-version`, so a repository cannot disable rules through `.cfgaudit.yml` and the scan does not run `claude`.

Secret matches are not copied into the report. Snippets from files that look like secret stores are withheld, and the remaining snippets are redacted.

## Bring your own xAI key

A visitor can send an xAI key for one scan. The only accepted place is the `X-AgentGuard-XAI-Key` header on `POST /api/scans`. The same value in the URL or in the JSON body is refused and is not used.

The process copies the header into a lease, then deletes it from the request headers. The lease is released in a `finally` block when the run finishes, the client disconnects, the run fails, or a cap hits. Scanner subprocesses do not receive the key. `XAI_API_KEY` from the server environment is a different value and is not passed to those processes either.

The report row, the HTTP response, the HTML, and the logs do not contain the key. Model text that echoes the key is replaced with `[redacted]` before it is saved. Error objects are scrubbed before they are logged or sent to Sentry. A 401 or 403 from xAI, a 429, or a failed call keeps the static-analysis report and fills the explanation from the built-in text. The client shows a fixed sentence. That sentence does not include the key.

A run stops at 120 seconds. The Grok call stops at 20 seconds. The server sends at most 8 findings in 1 Grok request. One address can start 4 of these scans in 1 hour.

The address is the socket remote address, with an IPv4-mapped IPv6 prefix removed. The cap is in process memory. It counts scans that pass the URL check and start, and it does not count a scan that was refused because the server was already at its concurrency limit. A scan without the header does not use this cap.

## Your use

Scan repositories you are allowed to read. The tool does not authenticate to GitHub and cannot see private repositories. Do not point it at a host other than `github.com`.
