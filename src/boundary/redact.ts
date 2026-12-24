const PATTERNS: RegExp[] = [
  /AKIA[0-9A-Z]{16}/g,
  /ghp_[A-Za-z0-9]{20,}/g,
  /github_pat_[A-Za-z0-9_]{20,}/g,
  /sk-(?:live|proj|ant)-[A-Za-z0-9_-]{8,}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
];

const QUOTED = /((?:password|passwd|secret|secret[_-]?key(?:[_-]?base)?|api[_-]?key|token)["']?\s*(?:=>|:=|[:=])\s*)(["'])((?:\\.|(?!\2)[^\\\r\n]){8,})\2/gi;
const UNQUOTED = /((?:password|passwd|secret|secret[_-]?key(?:[_-]?base)?|api[_-]?key|token)["']?\s*(?:=>|:=|[:=])\s*)(?!["'$[]|\[redacted\])(?!(?:true|false|null|none|nil|undefined|changeme|placeholder|example|dummy)\b)[^\s"'#]{8,}/gi;
const ENV_ASSIGN = /^(\uFEFF?[ \t]*(?:\d+[ \t]+)?(?:export[ \t]+)?)([A-Z_][A-Z0-9_]{0,127})=(?!["'$])(\S{8,})/gm;
const ENV_KEY = /SECRET|TOKEN|PASSWORD|API_KEY/;
const CODE_ROOT = /^(?:process\.env|os\.environ|req|res|params|body|query|headers|config|settings|this|self|env|ctx|user|input|data|args)(?:\.|\[)/;
const BRACKET_ENV = /^(?:process\.env|import\.meta\.env|os\.environ|ENV)\[['"][^'"\]]+['"]\]/i;
// Bare ":" is shared by YAML/config secrets and JS object literals, so only unambiguous runtime reads stay visible.
const COLON_CODE = /^(?:process\.env(?:\.[A-Za-z_][\w]*|\[)|import\.meta\.env(?:\.[A-Za-z_][\w]*|\[)|os\.environ\b|os\.getenv\b|ENV\[|params(?:\[|:)|req\.(?:body|query|params|headers)\b|request\.(?:args|form|json|headers|GET|POST)\b)/i;
const BRACE_EXPR = /^\{[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*|\['[^'\r\n]*'\]|\["[^"\r\n]*"\]|\[[0-9]+\]|\(\))*\}$/;
const BRACE_TRUNCATED = /^\{[A-Za-z_][A-Za-z0-9_]*(?:\.[A-Za-z_][A-Za-z0-9_]*|\['[^'\r\n]*'\]|\["[^"\r\n]*"\]|\[[0-9]+\]|\(\))*(?:\.[A-Za-z_][A-Za-z0-9_]*|\[['"]?[^'"\]\r\n]*)?$/;

function lineStart(source: string, offset: number): number {
  let start = offset;
  while (start > 0 && source.charCodeAt(start - 1) !== 10) {
    start -= 1;
  }
  return start;
}

function unescapedQuoteCount(source: string, start: number, end: number, quote: string): number {
  let count = 0;
  for (let index = start; index < end; index += 1) {
    if (source.charCodeAt(index) === 92) {
      index += 1;
      continue;
    }
    if (source[index] === quote) {
      count += 1;
    }
  }
  return count;
}

function quotedLooksDynamic(value: string, quote: string, source: string, offset: number): boolean {
  if (value.includes("${") || value.includes("#{") || BRACE_EXPR.test(value)) {
    return true;
  }
  const start = lineStart(source, offset);
  if (BRACE_TRUNCATED.test(value) && /(?:^|[^A-Za-z0-9_])f["']/.test(source.slice(start, offset))) {
    return true;
  }
  const other = quote === "\"" ? "'" : "\"";
  return new RegExp(`^\\${other}\\s*\\+`).test(value) || new RegExp(`\\+\\s*\\${other}$`).test(value);
}

function trailingPunctuation(value: string): string {
  let end = value.length;
  while (end > 0) {
    const code = value.charCodeAt(end - 1);
    if (code !== 59 && code !== 44) {
      break;
    }
    end -= 1;
  }
  return value.slice(end);
}

function unquotedLooksLikeCode(value: string, prefix: string): boolean {
  if (value.includes("${") || COLON_CODE.test(value) || BRACKET_ENV.test(value)) {
    return true;
  }
  if (!/(?:=>|:=|=)\s*$/.test(prefix)) {
    return false;
  }
  return CODE_ROOT.test(value) || /^[A-Za-z_][\w.]*\[[^\]]+\]/.test(value) || /^[A-Za-z_][\w.]*\(/.test(value);
}

export function redactText(value: string): string {
  let next = value;
  for (const pattern of PATTERNS) {
    next = next.replace(pattern, "[redacted]");
  }
  next = next.replace(QUOTED, (full, prefix: string, quote: string, inner: string, offset: number, source: string) => {
    const start = lineStart(source, offset);
    const keyQuoted = offset > start && (source[offset - 1] === "\"" || source[offset - 1] === "'");
    if (!keyQuoted && (unescapedQuoteCount(source, start, offset, quote) & 1) === 1) {
      return full;
    }
    if (inner === "[redacted]" || quotedLooksDynamic(inner, quote, source, offset)) {
      return full;
    }
    return `${prefix}${quote}[redacted]${quote}`;
  });
  next = next.replace(UNQUOTED, (full, prefix: string, offset: number, source: string) => {
    const assigned = full.slice(prefix.length);
    const trailing = trailingPunctuation(assigned);
    const core = trailing.length === 0 ? assigned : assigned.slice(0, -trailing.length);
    const rest = source.slice(offset + prefix.length);
    if (core === "[redacted]" || BRACKET_ENV.test(rest) || unquotedLooksLikeCode(core, prefix)) {
      return full;
    }
    return `${prefix}[redacted]${trailing}`;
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
