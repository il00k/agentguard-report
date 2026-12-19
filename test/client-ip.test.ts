import assert from "node:assert/strict";
import test from "node:test";
import { clientIpFromRequest, parseIp, trustsRailwayProxy } from "../src/http/client-ip.ts";
import { redactSecretHeaders } from "../src/http/secret-headers.ts";
import { redactSentryEvent } from "../src/observability/sentry.ts";
import { log } from "../src/log.ts";

test("local requests ignore forwarded headers", () => {
  assert.equal(
    clientIpFromRequest("127.0.0.1", { "x-forwarded-for": "198.51.100.9", "x-real-ip": "203.0.113.9" }, false),
    "127.0.0.1",
  );
});

test("Railway mode uses X-Real-IP and does not take a client-supplied forwarded prefix", () => {
  const edge = { "x-railway-edge": "jfk1" };
  assert.equal(
    clientIpFromRequest(
      "10.0.0.8",
      { ...edge, "x-real-ip": "203.0.113.40", "x-forwarded-for": "198.51.100.1, 203.0.113.40" },
      true,
    ),
    "203.0.113.40",
  );
  assert.equal(
    clientIpFromRequest("10.0.0.8", { ...edge, "x-forwarded-for": "198.51.100.1, 192.0.2.9" }, true),
    "192.0.2.9",
  );
  assert.equal(clientIpFromRequest("10.0.0.8", { ...edge, "x-forwarded-for": "203.0.113.8" }, true), "203.0.113.8");
});

test("Railway mode ignores forwarded headers when the edge request headers are absent", () => {
  assert.equal(
    clientIpFromRequest("10.0.0.8", { "x-real-ip": "203.0.113.40", "x-forwarded-for": "198.51.100.1" }, true),
    "10.0.0.8",
  );
});

test("Railway mode still reads X-Real-IP when the proxy peer is outside private ranges", () => {
  assert.equal(
    clientIpFromRequest("203.0.113.9", { "x-railway-edge": "jfk1", "x-real-ip": "198.51.100.7" }, true),
    "198.51.100.7",
  );
});

test("Railway detection looks at Railway environment variables", () => {
  assert.equal(trustsRailwayProxy({}), false);
  assert.equal(trustsRailwayProxy({ RAILWAY_ENVIRONMENT: "production" }), true);
});

test("parseIp accepts IPv4 and IPv6 and rejects a list", () => {
  assert.equal(parseIp("203.0.113.4"), "203.0.113.4");
  assert.equal(parseIp("2001:db8::1"), "2001:db8::1");
  assert.equal(parseIp("203.0.113.4, 192.0.2.1"), undefined);
});

test("secret headers are redacted and the logger drops header fields", () => {
  assert.deepEqual(
    redactSecretHeaders({
      "x-agentguard-xai-key": "secret-value",
      Authorization: "Bearer secret-value",
      accept: "application/json",
    }),
    {
      "x-agentguard-xai-key": "[redacted]",
      Authorization: "[redacted]",
      accept: "application/json",
    },
  );
  const event = redactSentryEvent({
    request: { headers: { authorization: "Bearer secret-value", "x-agentguard-xai-key": "secret-value" } },
  });
  assert.equal(event.request?.headers?.authorization, "[redacted]");
  assert.equal(event.request?.headers?.["x-agentguard-xai-key"], "[redacted]");
  const lines: string[] = [];
  const original = process.stderr.write;
  process.stderr.write = ((chunk: string | Uint8Array) => {
    lines.push(typeof chunk === "string" ? chunk : Buffer.from(chunk).toString("utf8"));
    return true;
  }) as typeof process.stderr.write;
  try {
    log("probe", { authorization: "Bearer secret-value", headers: "nope", id: "ok" });
  } finally {
    process.stderr.write = original;
  }
  const text = lines.join("");
  assert.equal(text.includes("secret-value"), false);
  assert.equal(text.includes("authorization"), false);
  assert.match(text, /"id":"ok"/);
});
