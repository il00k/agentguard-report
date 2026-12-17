import { log } from "../log.ts";

let ready = false;

export async function initSentry(env: NodeJS.ProcessEnv = process.env): Promise<void> {
  const dsn = env.SENTRY_DSN;
  if (dsn === undefined || dsn.trim().length === 0) {
    return;
  }
  try {
    const sentry = await import("@sentry/node");
    sentry.init({
      dsn,
      tracesSampleRate: 0,
      sendDefaultPii: false,
    });
    ready = true;
  } catch (error) {
    log("sentry", { state: "unavailable", detail: error instanceof Error ? error.name : "error" });
  }
}

export async function captureServerError(error: unknown): Promise<void> {
  if (!ready) {
    return;
  }
  try {
    const sentry = await import("@sentry/node");
    sentry.captureException(error);
  } catch {
    ready = false;
  }
}
