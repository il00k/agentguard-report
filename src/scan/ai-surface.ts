import fs from "node:fs";
import path from "node:path";
import { NO_AI_CONFIG_LINE, type AiConfigStatus } from "../domain/model.ts";

const AI_FILE_NAMES = new Set([
  "agents.md",
  "agents.override.md",
  "claude.md",
  "claude.local.md",
  "gemini.md",
  ".mcp.json",
  "mcp.json",
  "mcp_settings.json",
  "claude_desktop_config.json",
  ".cursorrules",
  ".windsurfrules",
  ".clinerules",
  "opencode.json",
  "opencode.jsonc",
]);

const AI_DIR_NAMES = new Set([".claude", ".agents", ".cursor", ".codex", ".mcp", ".gemini", ".windsurf", ".clinerules", ".roo", ".continue"]);
const SKIP_DIR_NAMES = new Set([".git", "node_modules", "vendor", "dist", "build", "coverage", ".venv", "venv"]);
const INCOMPLETE_LINE = "AI-agent config check was incomplete";

function isAiFile(name: string): boolean {
  const lower = name.toLowerCase();
  if (AI_FILE_NAMES.has(lower)) {
    return true;
  }
  return lower.endsWith("skill.md") || lower.endsWith(".mcp.json");
}

function isAiRelativePath(relative: string): boolean {
  const lower = relative.toLowerCase();
  if (lower === ".github/copilot-instructions.md" || lower.endsWith("/.github/copilot-instructions.md")) {
    return true;
  }
  return /(^|\/)\.github\/instructions\/[^/]+\.instructions\.md$/.test(lower)
    || /(^|\/)\.github\/prompts\/[^/]+\.prompt\.md$/.test(lower)
    || /(^|\/)\.github\/agents\/[^/]+\.md$/.test(lower);
}

export function detectAiConfig(repoDir: string): AiConfigStatus {
  const files: string[] = [];
  let incomplete = false;
  const walk = (dir: string, relative: string): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      incomplete = true;
      return;
    }
    for (const entry of entries) {
      if (SKIP_DIR_NAMES.has(entry.name)) {
        continue;
      }
      const nextRelative = relative.length === 0 ? entry.name : `${relative}/${entry.name}`;
      if (entry.isSymbolicLink()) {
        if (isAiFile(entry.name) || isAiRelativePath(nextRelative) || AI_DIR_NAMES.has(entry.name.toLowerCase())) {
          files.push(entry.isDirectory() ? `${nextRelative}/` : nextRelative);
        }
        continue;
      }
      if (entry.isDirectory()) {
        if (AI_DIR_NAMES.has(entry.name.toLowerCase())) {
          files.push(`${nextRelative}/`);
        }
        walk(path.join(dir, entry.name), nextRelative);
        continue;
      }
      if ((entry.isFile() && isAiFile(entry.name)) || isAiRelativePath(nextRelative)) {
        files.push(nextRelative);
      }
    }
  };
  walk(repoDir, "");
  files.sort();
  if (incomplete && files.length === 0) {
    return { found: false, files: [], statusLine: INCOMPLETE_LINE };
  }
  if (files.length === 0) {
    return { found: false, files: [], statusLine: NO_AI_CONFIG_LINE };
  }
  const listed = `AI-agent config files found: ${files.slice(0, 8).join(", ")}${files.length > 8 ? ", …" : ""}`;
  return {
    found: true,
    files,
    statusLine: incomplete ? `${listed}. ${INCOMPLETE_LINE}` : listed,
  };
}

export function pathLooksLikeAiConfig(filePath: string): boolean {
  const parts = filePath.split(/[\\/]/).filter((part) => part.length > 0);
  if (parts.some((part) => SKIP_DIR_NAMES.has(part))) {
    return false;
  }
  if (parts.some((part) => AI_DIR_NAMES.has(part.toLowerCase()))) {
    return true;
  }
  const relative = parts.join("/");
  const base = parts[parts.length - 1] ?? "";
  return isAiFile(base) || isAiRelativePath(relative);
}
