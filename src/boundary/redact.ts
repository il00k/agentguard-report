const PATTERNS: RegExp[] = [
  /AKIA[0-9A-Z]{16}/g,
  /ghp_[A-Za-z0-9]{20,}/g,
  /github_pat_[A-Za-z0-9_]{20,}/g,
  /sk-(?:live|proj|ant)-[A-Za-z0-9_-]{8,}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
];

const QUOTED = /((?:password|passwd|secret|secret[_-]?key(?:[_-]?base)?|api[_-]?key|token)["']?\s*(?:=>|[:=])\s*)(["'])(?:\\.|(?!\2)[^\\\r\n]){8,}\2/gi;
const ENV = /^(\s*(?:\d+\s+)?(?:export\s+)?[A-Z0-9_]*(?:SECRET|TOKEN|PASSWORD|API_KEY)[A-Z0-9_]*=)(?!["'$])\S{8,}/gm;
const UNQUOTED = /((?:password|passwd|secret|secret[_-]?key(?:[_-]?base)?|api[_-]?key|token)["']?\s*(?:=>|[:=])\s*)(?!["'$[]|\[redacted\])(?!(?:true|false|null|none|nil|undefined|changeme|placeholder|example|dummy)\b)(?![A-Za-z_][\w.]*\s*\()[^\s"'#]{8,}/gi;

export function redactText(value: string): string {
  let next = value;
  for (const pattern of PATTERNS) {
    next = next.replace(pattern, "[redacted]");
  }
  next = next.replace(QUOTED, "$1$2[redacted]$2");
  next = next.replace(UNQUOTED, "$1[redacted]");
  next = next.replace(ENV, "$1[redacted]");
  return next;
}

export function redactPreservingLines(text: string): string {
  let insideKey = false;
  return text.split(/\r?\n/).map((line) => {
    const redacted = redactText(line);
    if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(line)) {
      insideKey = true;
    }
    if (!insideKey) {
      return redacted;
    }
    if (/-----END [A-Z ]*PRIVATE KEY-----/.test(line)) {
      insideKey = false;
    }
    return "[redacted]";
  }).join("\n");
}

export function isSecretPath(repoPath: string): boolean {
  const base = repoPath.split("/").pop() ?? repoPath;
  if (base === ".env" || base.startsWith(".env.")) {
    return true;
  }
  return /(^|\/)(id_rsa|credentials)$|\.(pem|p12)$|(^|\/)\.(npmrc|pypirc|netrc)$/i.test(repoPath);
}
