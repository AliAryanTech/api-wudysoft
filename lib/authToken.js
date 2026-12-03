import { getToken } from "next-auth/jwt";
import apiConfig from "@/configs/apiConfig";

function parseCookies(header = "") {
  const out = {};
  String(header || "").split(/;\s*/).forEach((p) => {
    const i = p.indexOf("=");
    if (i > 0) {
      const k = p.slice(0, i).trim();
      const raw = p.slice(i + 1);
      try {
        out[k] = decodeURIComponent(raw);
      } catch {
        out[k] = raw;
      }
    }
  });
  return out;
}

/** Verifikasi JWT NextAuth dari header mentah (dipakai handshake Socket.IO). */
export async function tokenFromHeaders(headers) {
  const req = { headers: headers || {}, cookies: parseCookies(headers?.cookie) };
  const preferSecure = String(headers?.["x-forwarded-proto"] || "").split(",")[0].trim() === "https";
  for (const secureCookie of [preferSecure, !preferSecure]) {
    try {
      const t = await getToken({ req, secret: apiConfig.JWT_SECRET, secureCookie });
      if (t && !t.revoked) return t;
    } catch {}
  }
  return null;
}
