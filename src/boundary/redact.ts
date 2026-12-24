const PATTERNS: RegExp[] = [
  /AKIA[0-9A-Z]{16}/g,
  /ghp_[A-Za-z0-9]{20,}/g,
  /github_pat_[A-Za-z0-9_]{20,}/g,
  /sk-(?:live|proj|ant)-[A-Za-z0-9_-]{8,}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
];

const QUOTED = /((?:password|passwd|secret|secret[_-]?key(?:[_-]?base)?|api[_-]?key|token)["']?\s*(?:=>|[:=])\s*)(["'])((?:\\.|(?!\2)[^\\\r\n]){8,})\2/gi;
const UNQUOTED = /((?:password|passwd|secret|secret[_-]?key(?:[_-]?base)?|api[_-]?key|token)["']?\s*(?:=>|[:=])\s*)(?!["'$[]|\[redacted\])(?!(?:true|false|null|none|nil|undefined|changeme|placeholder|example|dummy)\b)(?![A-Za-z_][\w.]*\s*\()[^\s"'#]{8,}/gi;
const ENV_ASSIGN = /^(\s*(?:\d+\s+)?(?:export\s+)?)([A-Z][A-Z0-9_]{0,127})=(?!["'$])(\S{8,})/gm;
const ENV_KEY = /SECRET|TOKEN|PASSWORD|API_KEY/;
const MEMBER_ACCESS = /^[A-Za-z_$][\w$]*(?:\.[A-Za-z_$][\w$]*)+$/;

function quotedLooksDynamic(value: string): boolean {
  return value.includes("${") || value.includes("#{") || /['"]\s*\+|\+\s*['"]/.test(value);
}

function unquotedLooksLikeCode(value: string): boolean {
  if (/[[\]()]/.test(value)) {
    return true;
  }
  if (!MEMBER_ACCESS.test(value)) {
    return false;
  }
  return value.split(".").every((part) => part.length < 20);
}

export function redactText(value: string): string {
  let next = value;
  for (const pattern of PATTERNS) {
    next = next.replace(pattern, "[redacted]");
  }
  next = next.replace(QUOTED, (full, prefix: string, quote: string, inner: string) => {
    if (inner === "[redacted]" || quotedLooksDynamic(inner)) {
      return full;
    }
    return `${prefix}${quote}[redacted]${quote}`;
  });
  next = next.replace(UNQUOTED, (full, prefix: string) => {
    const assigned = full.slice(prefix.length);
    if (assigned === "[redacted]" || unquotedLooksLikeCode(assigned)) {
      return full;
    }
    return `${prefix}[redacted]`;
  });
  next = next.replace(ENV_ASSIGN, (full, lead: string, key: string, secret: string) => {
    if (!ENV_KEY.test(key) || secret === "[redacted]") {
      return full;
    }
    return `${lead}${key}=[redacted]`;
  });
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
