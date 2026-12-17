const PATTERNS: RegExp[] = [
  /AKIA[0-9A-Z]{16}/g,
  /ghp_[A-Za-z0-9]{20,}/g,
  /github_pat_[A-Za-z0-9_]{20,}/g,
  /sk-(?:live|proj|ant)-[A-Za-z0-9_-]{8,}/g,
  /-----BEGIN [A-Z ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z ]*PRIVATE KEY-----/g,
];

export function redactText(value: string): string {
  let next = value;
  for (const pattern of PATTERNS) {
    next = next.replace(pattern, "[redacted]");
  }
  return next;
}

const SECRET_FILE = /(^|\/)\.env$|\.pem$|id_rsa|credentials|\.npmrc$|\.pypirc$|\.netrc$/i;

export function isSecretPath(repoPath: string): boolean {
  return SECRET_FILE.test(repoPath);
}
