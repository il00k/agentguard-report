# Changelog

## [Unreleased]

### Added

- Challenge outcome `partial`, with a banner that says how many findings were reviewed.
- Grouped lockfile cards keep each advisory and show unique ID counts.
- Original Rails and ERB rules for CSRF skips, redirects, SQL interpolation, shell interpolation, and unescaped templates.

### Changed

- Signal tiers follow severity before text patterns. Low findings stay audit.
- The 400-finding cap keeps higher severity before signal.
- AI-agent config detection covers current agent files and folders, and does not follow symlinks.

### Fixed

- Redaction leaves SQL interpolation, concatenation, and code assignments visible, and ENV matching stays linear on long lines.
- Redaction uses same-line quote parity for SQL concatenation, and brace values stay visible only for identifier expressions.
- Redaction tracks string and comment state in one scan, keeps raw and method interpolation visible, and leaves continued SQL concatenation unredacted.
- Redaction treats triple quotes, Python string prefixes, and line-ending quotes correctly, and scans quote indexes after pattern redaction.
- Redaction masks plus-prefixed quoted secrets and keeps SQL concatenation visible by redacting the full file before slicing snippets.
- Redaction masks punctuated secrets after an unmatched quote, and explanations keep an already redacted snippet unchanged.
- Redaction masks secrets after an escaped newline and keeps compact continued SQL concatenation visible.
- Redaction masks plus-shaped secrets after a continued quote close.
- Redaction masks continued-quote secrets when later lines follow, and keeps truncated SQL calls visible.
- Redaction keeps compact calls, undotted bracket reads, and later-closed SQL concatenation visible, and masks plus-wrapped secrets before a later quote.
- Redaction keeps SQL concatenation visible when later query text has a semicolon or assignment, and masks expression-shaped secrets after a continued quote close.
- Redaction keeps mid-query SQL concatenation visible and does not treat ordinary words such as from or where as SQL.
- Redaction requires whole SQL words, keeps mid-query fragments visible, and scans SELECT/FROM checks in linear time.
- Redaction masks multi-line secret concatenation when quote state is unsure, and keeps same-line plus concatenation visible.
- Redaction keeps trailing punctuation on code assignments, treats Python `{name}` interpolation as dynamic, and still masks punctuated or dotted config secrets.
- Redaction keeps colon-style code reads, template expressions, and Go `:=` assignments visible, and masks `:=` secret literals.
- Bare colon assignments redact unquoted secrets unless the value is an unambiguous runtime or env read, including bracket env reads and `import.meta.env`.
- Path-join rules follow imported `join` names and Go import aliases.
- Grouped lockfile findings keep `uniqueCveCount` through the scan pipeline.
- A partial challenge reply is no longer reported as a completed pass.
- A scan with no findings skips the challenge pass and does not look all-clear.
- HIGH severity labels meet 4.5:1 contrast.

### Security

- Generic password, secret, API key, and token assignments are redacted before model calls and exports.
- LLM and MCP tags attach only when the finding involves AI-agent files or AI wording.
