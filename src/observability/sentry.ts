import { log } from "../log.ts";
import { redactSecretHeaders } from "../http/secret-headers.ts";

let ready = false;

type SentryHeaders = Record<string, string>;

type SentryEvent = {
  request?: {
    headers?: SentryHeaders;
  };
};

export function redactSentryEvent<T extends SentryEvent>(event: T): T {
  const headers = event.request?.headers;
  if (headers === undefined) {
    return event;
  }
  return {
    ...event,
    request: {
      ...event.request,
      headers: redactSecretHeaders(headers),
    },
  };
}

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
      beforeSend(event) {
        return redactSentryEvent(event);
      },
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
