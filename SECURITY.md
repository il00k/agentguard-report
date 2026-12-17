# Security

## Report a vulnerability

Open a private security advisory on this GitHub repository, or email the maintainers if you already have a contact. Describe the affected version, the request that reaches the bug, and the effect. Do not include live secrets, tokens, or exploit payloads.

We will confirm receipt and work on a fix in public once the report is specific enough to reproduce.

## What the server accepts

The scan endpoint accepts only `https://github.com/<owner>/<repo>`. It clones that URL read-only with Git's file protocol disabled, hooks disabled, and symlinks checked out as plain files. A checkout that contains a symlink pointing outside the temp directory, or that exceeds the file and byte limits, is deleted and not scanned.

Each scanner is a separate process with a timeout, an output cap, and a restricted environment. `XAI_API_KEY` and `SENTRY_DSN` are not passed to those processes. cfgaudit is invoked with `--config /dev/null` and `--claude-version`, so a repository cannot disable rules through `.cfgaudit.yml` and the scan does not run `claude`.

Secret matches are not copied into the report. Snippets from files that look like secret stores are withheld, and the remaining snippets are redacted.

## Your use

Scan repositories you are allowed to read. The tool does not authenticate to GitHub and cannot see private repositories. Do not point it at a host other than `github.com`.
