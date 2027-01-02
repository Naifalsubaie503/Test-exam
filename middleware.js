import { next } from "@vercel/functions";

export const config = { runtime: "nodejs" };

const SESSION_COOKIE = "__Host-hse_access";
const PUBLIC_PATHS = new Set([
  "/login.html", "/auth.js", "/admin.js", "/profile.js", "/help.js",
  "/styles.css", "/config.js", "/favicon.svg", "/robots.txt",
  "/release-mode.js", "/release-mode.css"
]);

function secureHeaders(isPrivate = true) {
  const headers = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Strict-Transport-Security": "max-age=31536000; includeSubDomains; preload"
  };
  if (isPrivate) {
    headers["Cache-Control"] = "private, no-store";
    headers["Vary"] = "Cookie";
  }
  return headers;
}

function getCookie(request, name) {
  const cookie = request.headers.get("Cookie") || "";
  const prefix = name + "=";
  for (const part of cookie.split(";")) {
    const value = part.trim();
    if (value.startsWith(prefix)) return value.slice(prefix.length);
  }
  return "";
}

function cookieHeader(value, maxAge) {
  return SESSION_COOKIE + "=" + value +
    "; Path=/; Max-Age=" + maxAge +
    "; Secure; HttpOnly; SameSite=Strict";
}

function tokenLifetime(token) {
  try {
    const part = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = part + "=".repeat((4 - part.length % 4) % 4);
    const payload = JSON.parse(atob(padded));
    return Math.max(1, Math.min(3600, Number(payload.exp) - Math.floor(Date.now() / 1000)));
  } catch {
    return 1;
  }
}

async function authorize(token) {
  const projectUrl = process.env.SUPABASE_URL;
  const anonKey = process.env.SUPABASE_ANON_KEY;
  if (!projectUrl || !anonKey || !token) return null;

  const endpoint = projectUrl.replace(/\/$/, "") + "/functions/v1/hse-identity?action=authorize";
  try {
    const response = await fetch(endpoint, {
      headers: { apikey: anonKey, Authorization: "Bearer " + token },
      signal: AbortSignal.timeout(8000)
    });
    if (!response.ok) return null;
    const result = await response.json();
    if (result.authorized !== true || !["employee", "admin"].includes(result.role)) return null;
    return result;
  } catch {
    return null;
  }
}

function json(body, status, headers = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: { "Content-Type": "application/json", "Cache-Control": "no-store", ...headers }
  });
}

function redirectTo(url, path) {
  const target = new URL(path, url.origin);
  if (path === "/login.html") {
    target.searchParams.set("next", url.pathname + url.search);
  }
  return new Response(null, {
    status: 302,
    headers: { Location: target.toString(), "Cache-Control": "no-store", ...secureHeaders() }
  });
}

export default async function middleware(request) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/api/logout") {
    if (request.method !== "POST") return json({ error: "Method not allowed." }, 405);
    if (request.headers.get("Origin") !== url.origin) return json({ error: "Forbidden." }, 403);
    return json({ signedOut: true }, 200, {
      ...secureHeaders(),
      "Set-Cookie": cookieHeader("", 0)
    });
  }

  if (path === "/api/session") {
    if (request.method !== "POST") return json({ error: "Method not allowed." }, 405);
    if (request.headers.get("Origin") !== url.origin) return json({ error: "Forbidden." }, 403);
    const match = (request.headers.get("Authorization") || "").match(/^Bearer\s+(.+)$/i);
    const token = match ? match[1] : "";
    if (!process.env.SUPABASE_URL || !process.env.SUPABASE_ANON_KEY) {
      return json({ error: "Session service is not configured on this deployment." }, 503);
    }
    const identity = await authorize(token);
    if (!identity) return json({ error: "Invalid or unauthorized session." }, 401);
    return json({ role: identity.role }, 200, {
      ...secureHeaders(),
      "Set-Cookie": cookieHeader(token, tokenLifetime(token))
    });
  }

  if (path === "/login") return redirectTo(url, "/login.html");
  if (path === "/profile") return redirectTo(url, "/profile.html");

  const token = getCookie(request, SESSION_COOKIE);
  const identity = token ? await authorize(token) : null;

  if (path === "/login.html") {
    if (identity) return redirectTo(url, identity.role === "admin" ? "/admin.html" : "/");
    return next({ headers: secureHeaders(false) });
  }

  if (path === "/admin.html" && !identity) {
    return next({ headers: secureHeaders(false) });
  }

  if (!identity) return redirectTo(url, "/login.html");

  if (
    identity.role === "employee" &&
    identity.mustChangePassword === true &&
    !["/profile.html", "/profile.js", "/styles.css", "/config.js", "/favicon.svg"].includes(path)
  ) {
    return redirectTo(url, "/profile.html");
  }

  if (PUBLIC_PATHS.has(path)) return next({ headers: secureHeaders(false) });

  if (path === "/admin.html" && identity.role !== "admin") return redirectTo(url, "/");
  if (path.startsWith("/admin") && identity.role !== "admin") return redirectTo(url, "/");

  return next({ headers: secureHeaders(true) });
}
