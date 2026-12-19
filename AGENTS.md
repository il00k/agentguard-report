# AgentGuard Report

AgentGuard Report is a non-Omarchy project. `omarchy-*` skills are opted out for this repository. Do not change global `omarchy-*` skill links.

Claude Code enforces that opt-out with `.claude/settings.json`, which denies `Skill(omarchy-*)`. Codex does not apply project-level `skills.config` today (`openai/codex#20210`). `.codex/config.toml` records the intended disable, and this file is the project-level instruction that stands until Codex honors that setting.

## What this repository is

A small TypeScript server. A visitor pastes a public GitHub URL. The server clones it read-only, runs each scanner as its own process, and keeps the report in the owning browser session.

Add a scanner by implementing `ScannerPlugin` in `src/scanners/` and registering it in `src/scanners/registry.ts`. The plugin runs a binary, parses JSON or SARIF, and returns `RawFinding` values. Normalization, OWASP tags, and explanations stay outside the plugin.

Do not vendor `semgrep-rules` or Commons Clause `opengrep-rules`. Rules under `rules/` are original and MIT licensed with this repository.
