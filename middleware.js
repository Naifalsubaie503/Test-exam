import { next } from "@vercel/functions";

const SESSION_COOKIE = "__Host-hse_access";
const SUPABASE_URL = process.env.SUPABASE_URL || "https://bxydwovrxhumpvaglmol.supabase.co";
const SUPABASE_ANON_KEY = process.env.SUPABASE_ANON_KEY || "sb_publishable_O-LC8qrFOH6jU_0Dtsk5pA_xPsCBmmM";

const PUBLIC_PATHS = new Set([
  "/login.html",
  "/auth.js",
  "/admin.js",
  "/profile.js",
  "/styles.css",
  "/config.js",
  "/favicon.svg",
  "/robots.txt",
]);

export const config = {
  runtime: "nodejs",
};

function redirectTo(url, path) {
  const target = new URL(path, url.origin);
  if (path === "/login.html") target.searchParams.set("next", url.pathname + url.search);
  return new Response(null, {
    status: 302,
    headers: { Location: target.toString(), "Cache-Control": "no-store" },
  });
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

function secureNext(isPrivate = true) {
  const headers = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "strict-origin-when-cross-origin",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Strict-Transport-Security": "max-age=31536000",
  };
  if (isPrivate) {
    headers["Cache-Control"] = "private, no-store";
    headers["Vary"] = "Cookie";
  }
  return next({ headers });
}

function cookieHeader(value, maxAge) {
  return SESSION_COOKIE + "=" + value +
    "; Path=/; Max-Age=" + maxAge +
    "; Secure; HttpOnly; SameSite=Strict";
}

async function authorize(token) {
  if (!SUPABASE_URL || !SUPABASE_ANON_KEY || !token) return null;
  const endpoint = SUPABASE_URL.replace(/\/$/, "") + "/functions/v1/hse-identity?action=authorize";
  try {
    const response = await fetch(endpoint, {
      headers: {
        apikey: SUPABASE_ANON_KEY,
        Authorization: "Bearer " + token,
      },
      signal: AbortSignal.timeout(8000),
    });
    if (!response.ok) return null;
    const result = await response.json();
    if (result.authorized !== true || !["employee", "admin"].includes(result.role)) return null;
    return result;
  } catch {
    return null;
  }
}

function tokenLifetime(token) {
  try {
    const segment = token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/");
    const padded = segment + "=".repeat((4 - segment.length % 4) % 4);
    const payload = JSON.parse(Buffer.from(padded, "base64").toString("utf8"));
    return Math.max(1, Math.min(3600, Number(payload.exp) - Math.floor(Date.now() / 1000)));
  } catch {
    return 1;
  }
}

function jsonResponse(body, status = 200, extraHeaders = {}) {
  return new Response(JSON.stringify(body), {
    status,
    headers: {
      "Content-Type": "application/json",
      "Cache-Control": "no-store",
      ...extraHeaders,
    },
  });
}

export default async function middleware(request) {
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/api/logout") {
    if (request.method !== "POST") return jsonResponse({ error: "Method not allowed." }, 405);
    if (request.headers.get("Origin") !== url.origin) return new Response("Forbidden", { status: 403 });
    return jsonResponse({ signedOut: true }, 200, { "Set-Cookie": cookieHeader("", 0) });
  }

  if (path === "/api/session") {
    if (request.method !== "POST") return jsonResponse({ error: "Method not allowed." }, 405);
    if (request.headers.get("Origin") !== url.origin) return new Response("Forbidden", { status: 403 });
    const match = (request.headers.get("Authorization") || "").match(/^Bearer\s+(.+)$/i);
    const token = match ? match[1] : "";
    const identity = await authorize(token);
    if (!identity) return jsonResponse({ error: "Invalid or unauthorized session." }, 401);
    return jsonResponse(
      { role: identity.role },
      200,
      { "Set-Cookie": cookieHeader(token, tokenLifetime(token)) },
    );
  }

  if (path === "/login") return redirectTo(url, "/login.html");
  if (path === "/profile") return redirectTo(url, "/profile.html");

  const isAsset = PUBLIC_PATHS.has(path) || /\.(?:css|js|svg|png|jpe?g|webp|ico|woff2?)$/i.test(path);
  if (isAsset) return secureNext(false);

  const token = getCookie(request, SESSION_COOKIE);
  const identity = token ? await authorize(token) : null;

  if (path === "/login.html") {
    if (identity) return redirectTo(url, identity.role === "admin" ? "/admin.html" : "/");
    return secureNext(false);
  }

  if (path === "/admin.html" && !identity) return secureNext(false);

  if (!identity) return redirectTo(url, "/login.html");

  if (
    identity.role === "employee" &&
    identity.mustChangePassword === true &&
    !["/profile.html", "/profile.js"].includes(path)
  ) {
    return redirectTo(url, "/profile.html");
  }

  if (path === "/admin.html" && identity.role !== "admin") return redirectTo(url, "/");
  if (path.startsWith("/admin") && identity.role !== "admin") return redirectTo(url, "/");

  return secureNext(true);
}
