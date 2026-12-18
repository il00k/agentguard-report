import type { IncomingHttpHeaders } from "node:http";
import { clientAddress } from "../domain/byok.ts";

const IPV4 = /^(?:\d{1,3}\.){3}\d{1,3}$/;
const IPV6 = /^[0-9a-f:]+$/i;

export function trustsRailwayProxy(env: NodeJS.ProcessEnv = process.env): boolean {
  return Boolean(
    env.RAILWAY_ENVIRONMENT ||
      env.RAILWAY_PROJECT_ID ||
      env.RAILWAY_SERVICE_ID ||
      env.RAILWAY_PUBLIC_DOMAIN,
  );
}

function headerString(headers: IncomingHttpHeaders, name: string): string | undefined {
  const value = headers[name];
  return typeof value === "string" ? value : undefined;
}

export function parseIp(raw: string): string | undefined {
  let value = raw.trim();
  if (value.startsWith("[") && value.endsWith("]")) {
    value = value.slice(1, -1);
  }
  if (value.length === 0 || value.length > 128) {
    return undefined;
  }
  if (IPV4.test(value)) {
    const parts = value.split(".").map((part) => Number(part));
    if (parts.length === 4 && parts.every((part) => Number.isInteger(part) && part >= 0 && part <= 255)) {
      return value;
    }
    return undefined;
  }
  if (value.includes(":") && IPV6.test(value)) {
    return value.toLowerCase();
  }
  return undefined;
}

function forwardedHops(value: string): string[] {
  const hops: string[] = [];
  for (const part of value.split(",")) {
    const parsed = parseIp(part);
    if (parsed !== undefined) {
      hops.push(parsed);
    }
  }
  return hops;
}

function ipv4Octets(ip: string): number[] | undefined {
  if (!IPV4.test(ip)) {
    return undefined;
  }
  const parts = ip.split(".").map((part) => Number(part));
  if (parts.length !== 4 || parts.some((part) => !Number.isInteger(part) || part < 0 || part > 255)) {
    return undefined;
  }
  return parts;
}

export function isTrustedProxyPeer(remoteAddress: string | undefined): boolean {
  const ip = clientAddress(remoteAddress);
  if (ip === "unknown") {
    return false;
  }
  const octets = ipv4Octets(ip);
  if (octets !== undefined) {
    const [a, b] = octets;
    if (a === undefined || b === undefined) {
      return false;
    }
    return (
      a === 10 ||
      a === 127 ||
      (a === 192 && b === 168) ||
      (a === 172 && b >= 16 && b <= 31) ||
      (a === 100 && b >= 64 && b <= 127) ||
      (a === 169 && b === 254)
    );
  }
  return ip === "::1" || ip.startsWith("fc") || ip.startsWith("fd") || ip.startsWith("fe80:");
}

function railwayEdgeRequest(headers: IncomingHttpHeaders): boolean {
  return headerString(headers, "x-railway-edge") !== undefined || headerString(headers, "x-railway-request-id") !== undefined;
}

export function clientIpFromRequest(
  remoteAddress: string | undefined,
  headers: IncomingHttpHeaders,
  trustRailway: boolean,
): string {
  const socketIp = clientAddress(remoteAddress);
  if (!trustRailway || !isTrustedProxyPeer(remoteAddress) || !railwayEdgeRequest(headers)) {
    return socketIp;
  }
  const realIp = headerString(headers, "x-real-ip");
  const parsedReal = realIp === undefined ? undefined : parseIp(realIp);
  if (parsedReal !== undefined) {
    return clientAddress(parsedReal);
  }
  const forwarded = headerString(headers, "x-forwarded-for");
  if (forwarded !== undefined) {
    const hops = forwardedHops(forwarded);
    if (hops.length === 1 && hops[0] !== undefined) {
      return clientAddress(hops[0]);
    }
    const trustedHop = hops.at(-1);
    if (trustedHop !== undefined) {
      return clientAddress(trustedHop);
    }
  }
  return socketIp;
}
