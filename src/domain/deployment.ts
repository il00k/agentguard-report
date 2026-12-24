import type { ChallengeProvider } from "./challenge-copy.ts";
import { isChallengeProvider } from "./challenge-copy.ts";
import { DEFAULT_GROK_MODEL, resolveGrokModel } from "./models.ts";

const MODEL_ID = /^[A-Za-z0-9][A-Za-z0-9._:-]{0,79}$/;

const HOSTED_PAAS_VARS = [
  "RAILWAY_ENVIRONMENT",
  "RAILWAY_PROJECT_ID",
  "RAILWAY_SERVICE_ID",
  "VERCEL",
  "RENDER",
  "FLY_APP_NAME",
] as const;

export type DeploymentModels = {
  grok: string;
  challengeProvider: ChallengeProvider;
  challengeModel: string;
  fixModel: string;
};

export type GrokCliHealth = {
  enabled: boolean;
  available?: boolean;
  authenticated?: boolean;
};

export function selfHosted(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.AGENTGUARD_SELF_HOSTED === "1";
}

export function hostedPaas(env: NodeJS.ProcessEnv = process.env): boolean {
  return HOSTED_PAAS_VARS.some((name) => {
    const value = env[name];
    return typeof value === "string" && value.trim().length > 0;
  });
}

export function grokCliRequested(env: NodeJS.ProcessEnv = process.env): boolean {
  return env.AGENTGUARD_GROK_CLI === "1";
}

export function grokCliEnabled(env: NodeJS.ProcessEnv = process.env): boolean {
  return selfHosted(env) && grokCliRequested(env) && !hostedPaas(env);
}

export function grokCliBlockedWarning(env: NodeJS.ProcessEnv = process.env): string | undefined {
  if (!grokCliRequested(env) || grokCliEnabled(env)) {
    return undefined;
  }
  if (hostedPaas(env)) {
    return "AGENTGUARD_GROK_CLI=1 is ignored on Railway and other hosted platforms. Local Grok CLI subscription auth stays off.";
  }
  if (!selfHosted(env)) {
    return "AGENTGUARD_GROK_CLI=1 requires AGENTGUARD_SELF_HOSTED=1. Local Grok CLI subscription auth stays off.";
  }
  return "AGENTGUARD_GROK_CLI=1 is disabled in this environment.";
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

function envGrokModel(env: NodeJS.ProcessEnv): string {
  return resolveGrokModel(parseModelId(env.XAI_MODEL) ?? DEFAULT_GROK_MODEL);
}

export function deploymentModels(env: NodeJS.ProcessEnv = process.env): DeploymentModels {
  const grok = envGrokModel(env);
  if (!selfHosted(env)) {
    return {
      grok,
      challengeProvider: "xai",
      challengeModel: grok,
      fixModel: grok,
    };
  }
  const providerRaw = env.AGENTGUARD_CHALLENGE_PROVIDER?.trim() ?? (grokCliEnabled(env) ? "xai" : "openai");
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
