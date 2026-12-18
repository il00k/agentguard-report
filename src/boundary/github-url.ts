export type PublicRepo = {
  owner: string;
  repo: string;
  htmlUrl: string;
  cloneUrl: string;
};

export type ParseRepoResult =
  | { ok: true; repo: PublicRepo }
  | { ok: false; error: string };

function isGitHubName(value: string): boolean {
  if (value.length === 0 || value.length > 100 || value === "." || value === "..") {
    return false;
  }
  return /^[A-Za-z0-9._][A-Za-z0-9._-]*$/.test(value);
}

function hasForbiddenCharacter(value: string): boolean {
  if (value.includes("\\") || value.includes("@") || value.includes("%")) {
    return true;
  }
  for (const char of value) {
    const code = char.charCodeAt(0);
    if (code <= 31 || code === 127) {
      return true;
    }
  }
  return false;
}

function fail(error: string): ParseRepoResult {
  return { ok: false, error };
}

export function parsePublicGitHubRepo(raw: string): ParseRepoResult {
  const input = raw.trim();
  if (input.length === 0 || input.length > 300) {
    return fail("Paste a https://github.com/owner/repo URL.");
  }
  if (hasForbiddenCharacter(input) || input.includes("..")) {
    return fail("That URL is not a public GitHub repository.");
  }
  let url: URL;
  try {
    url = new URL(input);
  } catch {
    return fail("Paste a https://github.com/owner/repo URL.");
  }
  if (url.protocol !== "https:" || url.hostname !== "github.com" || url.port !== "") {
    return fail("Only https://github.com/owner/repo is accepted.");
  }
  if (url.username !== "" || url.password !== "" || url.search !== "" || url.hash !== "") {
    return fail("That URL is not a public GitHub repository.");
  }
  if (url.pathname.includes("//")) {
    return fail("That URL is not a public GitHub repository.");
  }
  const parts = url.pathname.split("/").filter((part) => part.length > 0);
  if (parts.length !== 2) {
    return fail("Paste the repository root, not a file, pull request, or extra path.");
  }
  const owner = parts[0];
  let repo = parts[1];
  if (owner === undefined || repo === undefined) {
    return fail("Paste a https://github.com/owner/repo URL.");
  }
  if (repo.endsWith(".git")) {
    repo = repo.slice(0, -4);
  }
  if (!isGitHubName(owner) || !isGitHubName(repo)) {
    return fail("That owner or repository name is not accepted.");
  }
  return {
    ok: true,
    repo: {
      owner,
      repo,
      htmlUrl: `https://github.com/${owner}/${repo}`,
      cloneUrl: `https://github.com/${owner}/${repo}.git`,
    },
  };
}

export function buildCloneArgs(repo: PublicRepo, dest: string): string[] {
  return [
    "-c",
    "protocol.file.allow=never",
    "-c",
    "core.hooksPath=/dev/null",
    "-c",
    "core.symlinks=false",
    "clone",
    "--depth",
    "1",
    "--single-branch",
    "--no-tags",
    "--",
    repo.cloneUrl,
    dest,
  ];
}
