import fs from "node:fs";
import path from "node:path";
import { NO_AI_CONFIG_LINE, type AiConfigStatus } from "../domain/model.ts";

const AI_FILE_NAMES = new Set([
  "AGENTS.md",
  "CLAUDE.md",
  "GEMINI.md",
  ".mcp.json",
  "mcp.json",
  "mcp_settings.json",
  "claude_desktop_config.json",
]);

const AI_DIR_NAMES = new Set([".claude", ".agents", ".cursor", ".codex", ".mcp"]);
const SKIP_DIR_NAMES = new Set([".git", "node_modules", "vendor", "dist", "build", "coverage", ".venv", "venv"]);

function isAiFile(name: string): boolean {
  if (AI_FILE_NAMES.has(name)) {
    return true;
  }
  return name.endsWith("SKILL.md") || name.endsWith(".mcp.json");
}

export function detectAiConfig(repoDir: string): AiConfigStatus {
  const files: string[] = [];
  const walk = (dir: string, relative: string): void => {
    let entries: fs.Dirent[];
    try {
      entries = fs.readdirSync(dir, { withFileTypes: true });
    } catch {
      return;
    }
    for (const entry of entries) {
      if (SKIP_DIR_NAMES.has(entry.name)) {
        continue;
      }
      const nextRelative = relative.length === 0 ? entry.name : `${relative}/${entry.name}`;
      if (entry.isDirectory()) {
        if (AI_DIR_NAMES.has(entry.name)) {
          files.push(`${nextRelative}/`);
        }
        walk(path.join(dir, entry.name), nextRelative);
        continue;
      }
      if (entry.isFile() && isAiFile(entry.name)) {
        files.push(nextRelative);
      }
    }
  };
  walk(repoDir, "");
  files.sort();
  if (files.length === 0) {
    return { found: false, files: [], statusLine: NO_AI_CONFIG_LINE };
  }
  return {
    found: true,
    files,
    statusLine: `AI-agent config files found: ${files.slice(0, 8).join(", ")}${files.length > 8 ? ", …" : ""}`,
  };
}

export function pathLooksLikeAiConfig(filePath: string): boolean {
  const parts = filePath.split(/[\\/]/).filter((part) => part.length > 0);
  if (parts.some((part) => SKIP_DIR_NAMES.has(part))) {
    return false;
  }
  if (parts.some((part) => AI_DIR_NAMES.has(part))) {
    return true;
  }
  const base = parts[parts.length - 1] ?? "";
  return isAiFile(base);
}
