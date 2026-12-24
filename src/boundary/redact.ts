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
type QuoteScan = {
  closesDouble: Uint8Array;
  closesSingle: Uint8Array;
  continuedDouble: Uint8Array;
  continuedSingle: Uint8Array;
  openDouble: Int32Array;
  openSingle: Int32Array;
  fstring: Uint8Array;
};

function isIdentStart(code: number): boolean {
  return (code >= 65 && code <= 90) || (code >= 97 && code <= 122) || code === 95;
}

function isIdentPart(code: number): boolean {
  return isIdentStart(code) || (code >= 48 && code <= 57);
}

function isStringPrefix(source: string, quoteAt: number): boolean {
  let start = quoteAt;
  while (start > 0 && quoteAt - start < 2 && /[bBfFrRuU]/.test(source[start - 1] ?? "")) {
    start -= 1;
  }
  if (start === quoteAt || quoteAt - start > 2) {
    return false;
  }
  return start === 0 || !isIdentPart(source.charCodeAt(start - 1));
}

function scanQuotes(source: string): QuoteScan {
  const closesDouble = new Uint8Array(source.length);
  const closesSingle = new Uint8Array(source.length);
  const continuedDouble = new Uint8Array(source.length);
  const continuedSingle = new Uint8Array(source.length);
  const openDouble = new Int32Array(source.length);
  const openSingle = new Int32Array(source.length);
  openDouble.fill(-1);
  openSingle.fill(-1);
  const fstring = new Uint8Array(source.length);
  let doubleOpen = -1;
  let singleOpen = -1;
  let mode: "code" | "double" | "single" | "tripleDouble" | "tripleSingle" | "tick" = "code";
  let carry: "double" | "single" | null = null;
  let continued = false;
  let inComment = false;
  let escape = false;
  let lineHasF = 0;
  for (let index = 0; index < source.length; index += 1) {
    const code = source.charCodeAt(index);
    if (code === 10) {
      inComment = false;
      lineHasF = 0;
      if (mode === "double" || mode === "single") {
        if (escape) {
          continued = true;
        } else {
          carry = mode;
          mode = "code";
        }
      } else if (!escape) {
        carry = null;
      }
      escape = false;
      continue;
    }
    if (carry && mode === "code") {
      mode = carry;
      carry = null;
      continued = true;
    }
    fstring[index] = lineHasF;
    if (inComment) {
      continue;
    }
    if (escape) {
      escape = false;
      continue;
    }
    if (mode === "tripleDouble" || mode === "tripleSingle") {
      const quote = mode === "tripleDouble" ? 34 : 39;
      if (code === 92) {
        escape = true;
        continue;
      }
      if (code === quote && source.charCodeAt(index + 1) === quote && source.charCodeAt(index + 2) === quote) {
        index += 2;
        mode = "code";
      }
      continue;
    }
    if (mode === "tick") {
      if (code === 92) {
        escape = true;
        continue;
      }
      if (code === 96) {
        mode = "code";
      }
      continue;
    }
    if (mode === "double" || mode === "single") {
      if (code === 92) {
        escape = true;
        continue;
      }
      if (mode === "double" && code === 34) {
        closesDouble[index] = 1;
        openDouble[index] = doubleOpen;
        if (continued) {
          continuedDouble[index] = 1;
        }
        continued = false;
        mode = "code";
      } else if (mode === "single" && code === 39) {
        closesSingle[index] = 1;
        openSingle[index] = singleOpen;
        if (continued) {
          continuedSingle[index] = 1;
        }
        continued = false;
        mode = "code";
      }
      continue;
    }
    if (code === 35 || (code === 47 && source.charCodeAt(index + 1) === 47)) {
      inComment = true;
      continue;
    }
    if ((code === 102 || code === 70) && (source[index + 1] === "\"" || source[index + 1] === "'")) {
      lineHasF = 1;
    }
    if ((code === 114 || code === 82) && (source[index + 1] === "f" || source[index + 1] === "F") && (source[index + 2] === "\"" || source[index + 2] === "'")) {
      lineHasF = 1;
    }
    if ((code === 102 || code === 70) && (source[index + 1] === "r" || source[index + 1] === "R") && (source[index + 2] === "\"" || source[index + 2] === "'")) {
      lineHasF = 1;
    }
    if (code === 96) {
      mode = "tick";
      continue;
    }
    if (code === 34 || code === 39) {
      const quote = code === 34 ? "\"" : "'";
      if (source[index + 1] === quote && source[index + 2] === quote) {
        mode = code === 34 ? "tripleDouble" : "tripleSingle";
        index += 2;
        continue;
      }
      if (code === 34 || index === 0 || !isIdentPart(source.charCodeAt(index - 1)) || isStringPrefix(source, index)) {
        mode = code === 34 ? "double" : "single";
        if (code === 34) {
          doubleOpen = index;
        } else {
          singleOpen = index;
        }
      }
    }
  }
  return { closesDouble, closesSingle, continuedDouble, continuedSingle, openDouble, openSingle, fstring };
}

function readIdent(value: string, index: number): number {
  if (index >= value.length || !isIdentStart(value.charCodeAt(index))) {
    return -1;
  }
  let next = index + 1;
  while (next < value.length && isIdentPart(value.charCodeAt(next))) {
    next += 1;
  }
  return next;
}

function readQuoted(value: string, index: number, quote: string): number {
  if (value[index] !== quote) {
    return -1;
  }
  let next = index + 1;
  while (next < value.length && value[next] !== quote && value[next] !== "\n" && value[next] !== "\r") {
    next += 1;
  }
  return value[next] === quote ? next + 1 : -1;
}

function braceExpressionEnd(value: string, allowTruncated: boolean): boolean {
  if (value.charCodeAt(0) !== 123) {
    return false;
  }
  let index = readIdent(value, 1);
  if (index < 0) {
    return false;
  }
  while (index < value.length) {
    const char = value[index];
    if (char === "}") {
      return index === value.length - 1;
    }
    if (char === ".") {
      const next = readIdent(value, index + 1);
      if (next < 0) {
        return allowTruncated && index + 1 === value.length;
      }
      index = next;
      continue;
    }
    if (char === "[") {
      const ident = readIdent(value, index + 1);
      if (ident > 0 && value[ident] === "]") {
        index = ident + 1;
        continue;
      }
      let digits = index + 1;
      while (digits < value.length && value.charCodeAt(digits) >= 48 && value.charCodeAt(digits) <= 57) {
        digits += 1;
      }
      if (digits > index + 1 && value[digits] === "]") {
        index = digits + 1;
        continue;
      }
      const single = readQuoted(value, index + 1, "'");
      if (single > 0 && value[single] === "]") {
        index = single + 1;
        continue;
      }
      const double = readQuoted(value, index + 1, "\"");
      if (double > 0 && value[double] === "]") {
        index = double + 1;
        continue;
      }
      return allowTruncated;
    }
    if (char === "(") {
      const next = index + 1;
      if (value[next] === ")") {
        index = next + 1;
        continue;
      }
      const single = readQuoted(value, next, "'");
      const double = single < 0 ? readQuoted(value, next, "\"") : -1;
      const arg = single > 0 ? single : double;
      if (arg > 0 && value[arg] === ")") {
        index = arg + 1;
        continue;
      }
      return allowTruncated;
    }
    return false;
  }
  return allowTruncated;
}

function openedQuoteCloseAt(source: string, quoteAt: number, quote: string, scan: QuoteScan): number {
  const closes = quote === "\"" ? scan.closesDouble : scan.closesSingle;
  for (let index = quoteAt + 1; index < source.length; index += 1) {
    if (source[index] === quote && closes[index] === 1) {
      return index;
    }
  }
  return -1;
}

function continuedConcatKind(inner: string): "expression" | "compactIdent" | "literal" {
  let index = 0;
  while (inner[index] === " " || inner[index] === "\t") {
    index += 1;
  }
  if (inner[index] !== "+") {
    return "literal";
  }
  index += 1;
  const spaced = inner[index] === " " || inner[index] === "\t";
  while (inner[index] === " " || inner[index] === "\t") {
    index += 1;
  }
  const identEnd = readIdent(inner, index);
  if (identEnd < 0) {
    return "literal";
  }
  index = identEnd;
  let structured = spaced;
  while (index < inner.length) {
    if (inner[index] === ".") {
      const next = readIdent(inner, index + 1);
      if (next < 0) {
        return "literal";
      }
      index = next;
      structured = true;
      continue;
    }
    if (inner[index] === "(" || inner[index] === "[") {
      const close = inner[index] === "(" ? ")" : "]";
      const closed = inner.indexOf(close, index + 1);
      if (closed < 0) {
        return "expression";
      }
      index = closed + 1;
      structured = true;
      continue;
    }
    break;
  }
  while (inner[index] === " " || inner[index] === "\t") {
    index += 1;
  }
  if (inner[index] === "+" && inner.slice(index + 1).trim() === "") {
    return structured ? "expression" : "compactIdent";
  }
  return "literal";
}

function findSqlWord(text: string, word: string, limit: number): number {
  const lower = text.toLowerCase();
  const needle = word.toLowerCase();
  let from = 0;
  while (from < limit) {
    const at = lower.indexOf(needle, from);
    if (at < 0 || at >= limit) {
      return -1;
    }
    const end = at + needle.length;
    const beforeOk = at === 0 || !isIdentPart(text.charCodeAt(at - 1));
    const afterOk = end >= text.length || !isIdentPart(text.charCodeAt(end));
    if (beforeOk && afterOk && end <= limit) {
      return at;
    }
    from = at + 1;
  }
  return -1;
}

function continuedStringLooksLikeSql(source: string, scan: QuoteScan, quoteAt: number, quote: string): boolean {
  const openAt = quote === "\"" ? scan.openDouble[quoteAt] : scan.openSingle[quoteAt];
  if (openAt === undefined || openAt < 0) {
    return false;
  }
  const before = source.slice(openAt + 1, quoteAt);
  const comparison = /(?:^|[^A-Za-z0-9_])(?:WHERE|AND|OR|HAVING|ON|SET)\s+[`"[]?[\w.]+[`"\]]?\s*=\s*$/i.exec(before);
  if (!comparison) {
    return false;
  }
  const selectAt = findSqlWord(before, "select", before.length);
  const fromAt = findSqlWord(before, "from", before.length);
  const updateAt = findSqlWord(before, "update", before.length);
  const setAt = findSqlWord(before, "set", before.length);
  const strongSql = (selectAt >= 0 && fromAt > selectAt)
    || findSqlWord(before, "insert", before.length) >= 0 && findSqlWord(before, "into", before.length) >= 0
    || (updateAt >= 0 && setAt > updateAt)
    || findSqlWord(before, "delete", before.length) >= 0 && fromAt >= 0;
  if (strongSql || /^\s*(?:WHERE|AND|OR|HAVING|ON|SET)\b/i.test(before)) {
    return true;
  }
  return /(?:^|[^A-Za-z0-9_])(?:WHERE|AND|OR|HAVING|ON|SET)\s+[`"[]?[\w.]+[`"\]]?\s*=/i.test(before.slice(0, comparison.index));
}

function quotedLooksDynamic(value: string, quote: string, fstring: boolean): boolean {
  if (value.includes("${") || value.includes("#{") || braceExpressionEnd(value, false)) {
    return true;
  }
  if (fstring && braceExpressionEnd(value, true)) {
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

function redactQuoted(value: string, scan: QuoteScan, base: number, source: string): string {
  return value.replace(QUOTED, (full, prefix: string, quote: string, inner: string, offset: number) => {
    const quoteAt = base + offset + prefix.length;
    const closes = quote === "\"" ? scan.closesDouble[quoteAt] : scan.closesSingle[quoteAt];
    if (closes === 1) {
      const continuedClose = quote === "\"" ? scan.continuedDouble[quoteAt] : scan.continuedSingle[quoteAt];
      const endQuoteAt = quoteAt + 1 + inner.length;
      const endCloses = quote === "\"" ? scan.closesDouble[endQuoteAt] : scan.closesSingle[endQuoteAt];
      const closeAt = openedQuoteCloseAt(source, endQuoteAt, quote, scan);
      const kind = continuedConcatKind(inner);
      const continuedConcat = endCloses !== 1 && closeAt >= 0 && (kind === "expression" || kind === "compactIdent") && continuedStringLooksLikeSql(source, scan, quoteAt, quote);
      if (continuedClose === 1 && inner !== "[redacted]" && !continuedConcat && !quotedLooksDynamic(inner, quote, scan.fstring[base + offset] === 1)) {
        return `${prefix}${quote}[redacted]${quote}`;
      }
      return full;
    }
    if (inner === "[redacted]" || quotedLooksDynamic(inner, quote, scan.fstring[base + offset] === 1)) {
      return full;
    }
    return `${prefix}${quote}[redacted]${quote}`;
  });
}

function redactAssignments(value: string): string {
  const next = value.replace(UNQUOTED, (full, prefix: string, offset: number, source: string) => {
    const assigned = full.slice(prefix.length);
    const trailing = trailingPunctuation(assigned);
    const core = trailing.length === 0 ? assigned : assigned.slice(0, -trailing.length);
    const rest = source.slice(offset + prefix.length);
    if (core === "[redacted]" || BRACKET_ENV.test(rest) || unquotedLooksLikeCode(core, prefix)) {
      return full;
    }
    return `${prefix}[redacted]${trailing}`;
  });
  return next.replace(ENV_ASSIGN, (full, lead: string, key: string, secret: string) => {
    if (!ENV_KEY.test(key) || secret === "[redacted]") {
      return full;
    }
    return `${lead}${key}=[redacted]`;
  });
}

function redactPatterns(value: string): string {
  let next = value;
  for (const pattern of PATTERNS) {
    next = next.replace(pattern, "[redacted]");
  }
  return next;
}

export function redactText(value: string): string {
  const next = redactPatterns(value);
  return redactAssignments(redactQuoted(next, scanQuotes(next), 0, next));
}

export function redactPreservingLines(text: string): string {
  const original = text.split(/\r?\n/);
  const lines = original.map((line) => redactPatterns(line));
  const joined = lines.join("\n");
  const scan = scanQuotes(joined);
  let insideKey = false;
  let base = 0;
  return lines.map((line, index) => {
    const redacted = redactAssignments(redactQuoted(line, scan, base, joined));
    base += line.length + 1;
    const source = original[index] ?? line;
    if (/-----BEGIN [A-Z ]*PRIVATE KEY-----/.test(source)) {
      insideKey = true;
    }
    if (!insideKey) {
      return redacted;
    }
    if (/-----END [A-Z ]*PRIVATE KEY-----/.test(source)) {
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
