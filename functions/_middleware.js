const SESSION_COOKIE = "__Host-hse_access";
const PUBLIC_PATHS = new Set([
  "/login.html",
  "/auth.js",
  "/admin.js",
  "/profile.js",
  "/styles.css",
  "/config.js",
  "/favicon.svg",
  "/robots.txt"
]);

function redirectTo(url, path) {
  const target = new URL(path, url.origin);
  if (path === "/login.html") {
    target.searchParams.set("next", url.pathname + url.search);
  }
  return new Response(null, {
    status: 302,
    headers: { Location: target.toString(), "Cache-Control": "no-store" }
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

function secureResponse(response, isPrivate = true) {
  const headers = new Headers(response.headers);
  headers.set("X-Content-Type-Options", "nosniff");
  headers.set("X-Frame-Options", "DENY");
  headers.set("Referrer-Policy", "strict-origin-when-cross-origin");
  headers.set("Permissions-Policy", "camera=(), microphone=(), geolocation=()");
  headers.set("Strict-Transport-Security", "max-age=31536000; includeSubDomains");
  if (isPrivate) {
    headers.set("Cache-Control", "private, no-store");
    headers.set("Vary", "Cookie");
  }
  return new Response(response.body, {
    status: response.status,
    statusText: response.statusText,
    headers
  });
}

function cookieHeader(value, maxAge) {
  return SESSION_COOKIE + "=" + value +
    "; Path=/; Max-Age=" + maxAge +
    "; Secure; HttpOnly; SameSite=Strict";
}

async function authorize(token, env) {
  if (!env.SUPABASE_URL || !env.SUPABASE_ANON_KEY || !token) return null;
  const endpoint = env.SUPABASE_URL.replace(/\/$/, "") + "/functions/v1/hse-identity?action=authorize";
  try {
    const response = await fetch(endpoint, {
      headers: {
        apikey: env.SUPABASE_ANON_KEY,
        Authorization: "Bearer " + token
      },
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

function tokenLifetime(token) {
  try {
    const payload = JSON.parse(atob(token.split(".")[1].replace(/-/g, "+").replace(/_/g, "/")));
    return Math.max(1, Math.min(3600, Number(payload.exp) - Math.floor(Date.now() / 1000)));
  } catch {
    return 1;
  }
}

export async function onRequest(context) {
  const { request, env, next } = context;
  const url = new URL(request.url);
  const path = url.pathname;

  if (path === "/api/logout" && request.method === "POST") {
    if (request.headers.get("Origin") !== url.origin) {
      return new Response("Forbidden", { status: 403 });
    }
    return new Response(JSON.stringify({ signedOut: true }), {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "Set-Cookie": cookieHeader("", 0)
      }
    });
  }

  if (path === "/api/session" && request.method === "POST") {
    if (request.headers.get("Origin") !== url.origin) {
      return new Response("Forbidden", { status: 403 });
    }
    const match = (request.headers.get("Authorization") || "").match(/^Bearer\s+(.+)$/i);
    const token = match ? match[1] : "";
    const identity = await authorize(token, env);
    if (!identity) return new Response("Invalid or unauthorized session", { status: 401 });
    return new Response(JSON.stringify({ role: identity.role }), {
      status: 200,
      headers: {
        "Content-Type": "application/json",
        "Cache-Control": "no-store",
        "Set-Cookie": cookieHeader(token, tokenLifetime(token))
      }
    });
  }

  if (path === "/login") return redirectTo(url, "/login.html");
  if (path === "/profile") return redirectTo(url, "/profile.html");

  const token = getCookie(request, SESSION_COOKIE);
  const identity = token ? await authorize(token, env) : null;

  if (path === "/login.html") {
    if (identity) return redirectTo(url, identity.role === "admin" ? "/admin.html" : "/");
    return secureResponse(await next(), false);
  }

  if (path === "/admin.html" && !identity) {
    // The administrator sign-in shell is public; all administrator data/actions
    // remain protected by the Edge Function and admin membership check.
    return secureResponse(await next(), false);
  }

  if (!identity) return redirectTo(url, "/login.html");

  if (
    identity.role === "employee" &&
    identity.mustChangePassword === true &&
    !["/profile.html", "/profile.js", "/styles.css", "/config.js", "/favicon.svg"].includes(path)
  ) {
    return redirectTo(url, "/profile.html");
  }

  if (PUBLIC_PATHS.has(path)) return secureResponse(await next(), false);

  if (path === "/admin.html" && identity.role !== "admin") {
    return redirectTo(url, "/");
  }

  if (path.startsWith("/admin") && identity.role !== "admin") {
    return redirectTo(url, "/");
  }

  return secureResponse(await next(), true);
}
