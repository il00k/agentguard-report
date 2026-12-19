import type { ChallengeProvider } from "./challenge-copy.ts";
import { isChallengeProvider } from "./challenge-copy.ts";

const MODEL_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$/;

export type DeploymentModels = {
  grok: string;
  challengeProvider: ChallengeProvider;
  challengeModel: string;
  fixModel: string;
};

export function selfHosted(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.AGENTGUARD_SELF_HOSTED === "1";
}

export function parseModelId(value: unknown): string | undefined {
  if (typeof value !== "string") {
    return undefined;
  }
  const trimmed = value.trim();
  return MODEL_ID.test(trimmed) ? trimmed : undefined;
}

function envModel(env: NodeJS.ProcessEnv, name: string, fallback: string): string {
  return parseModelId(env[name]) ?? fallback;
}

export function deploymentModels(env: NodeJS.ProcessEnv = process.env): DeploymentModels {
  const grok = envModel(env, "XAI_MODEL", selfHosted(env) ? "grok-4-fast" : "auto");
  if (!selfHosted(env)) {
    return {
      grok,
      challengeProvider: "xai",
      challengeModel: grok,
      fixModel: grok,
    };
  }
  const providerRaw = env.AGENTGUARD_CHALLENGE_PROVIDER?.trim() ?? "openai";
  const challengeProvider = isChallengeProvider(providerRaw) ? providerRaw : "openai";
  return {
    grok,
    challengeProvider,
    challengeModel: envModel(env, "AGENTGUARD_CHALLENGE_MODEL", challengeProvider === "xai" ? grok : challengeProvider === "gemini" ? "gemini-4-neon" : "gpt-6.2-sol"),
    fixModel: envModel(env, "AGENTGUARD_FIX_MODEL", "claude-opus-5-5"),
  };
}

export function modelOverride(selfHostedMode: boolean, requested: unknown, fallback: string): string {
  if (!selfHostedMode) {
    return fallback;
  }
  return parseModelId(requested) ?? fallback;
}
