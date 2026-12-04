/**
 * Logika akun (server-only): daftar, masuk, lupa password akun credential, dan penautan OAuth.
 * Dipakai oleh lib/auth.js (NextAuth), /api/auth, dan /api/auth/forgot-password.
 */
import bcrypt from "bcryptjs";
import mongoose from "mongoose";
import crypto from "crypto";
import jwt from "jsonwebtoken";
import connectMongo from "@/lib/mongoose";
import User from "@/models/User";
import apiConfig from "@/configs/apiConfig";
import { notifyJoin } from "@/lib/notify";

const BCRYPT_COST = 11;
const MAX_ATTEMPTS = 5;
const LOCK_MS = 10 * 60 * 1000;

export class AuthError extends Error {
  constructor(message, code = "AUTH_ERROR") {
    super(message);
    this.name = "AuthError";
    this.code = code;
  }
}

/* ---------------- validasi ---------------- */
export const normalizeEmail = (v) => String(v || "").trim().toLowerCase();

export function validateEmail(email) {
  return /^[^\s@]{1,64}@[^\s@]+\.[^\s@]{2,}$/.test(email) && email.length <= 254;
}

export function validatePassword(pw) {
  const p = String(pw || "");
  if (p.length < 8) return "Password minimal 8 karakter";
  if (p.length > 72) return "Password maksimal 72 karakter";
  if (!/[A-Za-z]/.test(p) || !/\d/.test(p)) return "Password harus mengandung huruf dan angka";
  return null;
}

export function cleanName(v, fallback = "") {
  const s = String(v || "")
    .replace(/[\u0000-\u001f\u007f<>]/g, "")
    .replace(/\s+/g, " ")
    .trim()
    .slice(0, 32);
  return s || fallback;
}

/* ---------------- vault AES-256-GCM ---------------- */
const VAULT_PREFIX = "v1:";

function vaultKey() {
  return crypto
    .createHash("sha256")
    .update(`wudysoft-pw-vault::${apiConfig.JWT_SECRET}`)
    .digest();
}

export function encryptPasswordVault(plain) {
  const text = String(plain || "");
  if (!text) return undefined;
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", vaultKey(), iv);
  const encrypted = Buffer.concat([cipher.update(text, "utf8"), cipher.final()]);
  const tag = cipher.getAuthTag();
  return `${VAULT_PREFIX}${iv.toString("hex")}:${tag.toString("hex")}:${encrypted.toString("hex")}`;
}

export function decryptPasswordVault(stored) {
  const s = String(stored || "");
  if (!s.startsWith(VAULT_PREFIX)) return null;
  const parts = s.slice(VAULT_PREFIX.length).split(":");
  if (parts.length !== 3) return null;
  try {
    const [ivHex, tagHex, dataHex] = parts;
    const decipher = crypto.createDecipheriv("aes-256-gcm", vaultKey(), Buffer.from(ivHex, "hex"));
    decipher.setAuthTag(Buffer.from(tagHex, "hex"));
    const decrypted = Buffer.concat([
      decipher.update(Buffer.from(dataHex, "hex")),
      decipher.final(),
    ]);
    return decrypted.toString("utf8");
  } catch {
    return null;
  }
}

/** Buat password acak yang mudah dibaca, pasti lolos validatePassword (huruf besar, kecil, angka). */
export function generateReadablePassword() {
  const upper = "ABCDEFGHJKLMNPQRSTUVWXYZ";
  const lower = "abcdefghjkmnpqrstuvwxyz";
  const digits = "23456789";
  const all = upper + lower + digits;
  const pick = (pool) => pool[crypto.randomInt(0, pool.length)];
  const chars = [
    pick(upper),
    pick(upper),
    pick(lower),
    pick(lower),
    pick(digits),
    pick(digits),
    ...Array.from({ length: 6 }, () => pick(all)),
  ];
  for (let i = chars.length - 1; i > 0; i--) {
    const j = crypto.randomInt(0, i + 1);
    [chars[i], chars[j]] = [chars[j], chars[i]];
  }
  return chars.join("");
}

/* ---------------- util ---------------- */
let _dummy;
const dummyHash = async () => (_dummy ||= await bcrypt.hash("wudysoft-dummy-password", BCRYPT_COST));

const isBcryptHash = (s) => /^\$2[aby]\$\d{2}\$/.test(String(s || ""));

function safeEqual(a, b) {
  const ha = crypto.createHash("sha256").update(String(a)).digest();
  const hb = crypto.createHash("sha256").update(String(b)).digest();
  return crypto.timingSafeEqual(ha, hb);
}

export const issueApiToken = (id) =>
  jwt.sign({ id: String(id) }, apiConfig.JWT_SECRET, { expiresIn: "7d" });

export function publicUser(doc) {
  return {
    id: String(doc._id),
    email: doc.email,
    name: doc.name || doc.email?.split("@")[0] || "User",
    image: doc.image || null,
    role: doc.role || "user",
    provider: doc.provider || "credentials",
  };
}

/** Bentuk lengkap untuk halaman profil (tanpa data sensitif). */
export function profileOf(doc) {
  return {
    ...publicUser(doc),
    bio: doc.bio || "",
    emailVerified: Boolean(doc.emailVerified),
    hasPassword: Boolean(doc.password),
    providers: (doc.providers || []).map((p) => ({ provider: p.provider, linkedAt: p.linkedAt })),
    createdAt: doc.createdAt,
    lastLoginAt: doc.lastLoginAt,
    updatedAt: doc.updatedAt,
  };
}

/** Ambil data terbaru dari DB (untuk menyegarkan token sesi). null bila akun sudah tidak ada. */
export async function findUserById(id) {
  if (!mongoose.isValidObjectId(id)) return null;
  await connectMongo();
  return User.findById(id);
}

/* ---------------- profil ---------------- */
export function validateImageUrl(v) {
  const s = String(v || "").trim();
  if (!s) return "";
  if (s.length > 300) throw new AuthError("URL foto terlalu panjang (maks 300 karakter)", "INVALID_IMAGE");
  if (!/^https:\/\//i.test(s)) throw new AuthError("URL foto harus diawali https://", "INVALID_IMAGE");
  try { new URL(s); } catch { throw new AuthError("URL foto tidak valid", "INVALID_IMAGE"); }
  return s;
}

const AVATAR_MAX_BYTES = 60 * 1024;

export async function updateProfile(id, { name, bio, image, avatarData, removeAvatar }) {
  const doc = await findUserById(id);
  if (!doc) throw new AuthError("Akun tidak ditemukan", "NOT_FOUND");
  if (name !== undefined) {
    const n = cleanName(name);
    if (!n) throw new AuthError("Nama tidak boleh kosong", "INVALID_NAME");
    doc.name = n;
  }
  if (bio !== undefined) doc.bio = String(bio || "").replace(/[\u0000-\u001f\u007f<>]/g, " ").trim().slice(0, 160);
  if (avatarData) {
    const m = /^data:image\/(jpeg|png|webp);base64,([A-Za-z0-9+/=]+)$/.exec(String(avatarData));
    if (!m) throw new AuthError("Format foto tidak didukung (JPEG/PNG/WebP)", "INVALID_IMAGE");
    if (Math.ceil((m[2].length * 3) / 4) > AVATAR_MAX_BYTES) throw new AuthError("Foto terlalu besar (maks 60 KB setelah dikecilkan)", "INVALID_IMAGE");
    doc.avatarData = String(avatarData);
    doc.image = `/api/avatar/${doc._id}?v=${Date.now().toString(36)}`;
  } else if (removeAvatar) {
    doc.avatarData = undefined;
    doc.image = "";
  } else if (image !== undefined) {
    doc.image = validateImageUrl(image);
    doc.avatarData = undefined;
  }
  await doc.save();
  return profileOf(doc);
}

export async function changePassword(id, { current, next }) {
  if (!mongoose.isValidObjectId(id)) throw new AuthError("Akun tidak ditemukan", "NOT_FOUND");
  await connectMongo();
  const doc = await User.findById(id).select("+password +passwordVault");
  if (!doc) throw new AuthError("Akun tidak ditemukan", "NOT_FOUND");
  const pwError = validatePassword(next);
  if (pwError) throw new AuthError(pwError, "WEAK_PASSWORD");
  if (doc.password) {
    const stored = doc.password;
    const ok = isBcryptHash(stored) ? await bcrypt.compare(String(current || ""), stored) : safeEqual(String(current || "").trim(), stored);
    if (!ok) throw new AuthError("Password saat ini salah", "INVALID_CREDENTIALS");
  }
  const plainNext = String(next);
  doc.password = await bcrypt.hash(plainNext, BCRYPT_COST);
  doc.passwordVault = encryptPasswordVault(plainNext);
  doc.failedAttempts = 0;
  doc.lockUntil = undefined;
  await doc.save();
  return profileOf(doc);
}

/** Pastikan indeks unik email benar-benar ada (autoIndex tidak andal di serverless). */
let _indexes;
const ensureIndexes = () => (_indexes ||= User.init().catch(() => { _indexes = undefined; }));

/* ---------------- daftar ---------------- */
export async function registerUser({ name, email, password, ip }) {
  email = normalizeEmail(email);
  if (!validateEmail(email)) throw new AuthError("Format email tidak valid", "INVALID_EMAIL");
  const pwError = validatePassword(password);
  if (pwError) throw new AuthError(pwError, "WEAK_PASSWORD");

  await connectMongo();
  await ensureIndexes();

  const exists = await User.findOne({ email });
  if (exists) throw new AuthError("Email sudah terdaftar. Silakan masuk.", "EMAIL_TAKEN");

  const plain = String(password);
  const hash = await bcrypt.hash(plain, BCRYPT_COST);
  const vault = encryptPasswordVault(plain);
  try {
    const doc = await User.create({
      email,
      name: cleanName(name, email.split("@")[0]),
      password: hash,
      passwordVault: vault,
      provider: "credentials",
      providers: [{ provider: "credentials", providerId: email }],
      ipAddress: ip,
      lastLoginAt: new Date(),
    });
    notifyJoin({ name: doc.name, email: doc.email, provider: "credentials" });
    return publicUser(doc);
  } catch (err) {
    if (err?.code === 11000) throw new AuthError("Email sudah terdaftar. Silakan masuk.", "EMAIL_TAKEN");
    throw err;
  }
}

/* ---------------- masuk ---------------- */
export async function verifyUser({ email, password, ip }) {
  email = normalizeEmail(email);
  const generic = new AuthError("Email atau password salah", "INVALID_CREDENTIALS");
  if (!email || !password) throw new AuthError("Email dan password wajib diisi", "MISSING_FIELDS");

  await connectMongo();
  const doc = await User.findOne({ email }).select("+password +passwordVault");
  if (!doc) {
    await bcrypt.compare(String(password), await dummyHash());
    throw generic;
  }

  if (doc.lockUntil && doc.lockUntil.getTime() > Date.now()) {
    const mins = Math.ceil((doc.lockUntil.getTime() - Date.now()) / 60000);
    throw new AuthError(`Terlalu banyak percobaan gagal. Coba lagi dalam ${mins} menit.`, "LOCKED");
  }

  const stored = doc.password;
  const inputPw = String(password);
  let ok = false;
  if (!stored) {
    ok = false;
  } else if (isBcryptHash(stored)) {
    ok = await bcrypt.compare(inputPw, stored);
  } else {
    ok = safeEqual(inputPw.trim(), stored);
    if (ok) {
      doc.password = await bcrypt.hash(inputPw.trim(), BCRYPT_COST);
      doc.passwordVault = encryptPasswordVault(inputPw.trim());
    }
  }

  if (!ok) {
    doc.failedAttempts = (doc.failedAttempts || 0) + 1;
    if (doc.failedAttempts >= MAX_ATTEMPTS) {
      doc.lockUntil = new Date(Date.now() + LOCK_MS);
      doc.failedAttempts = 0;
    }
    await doc.save();
    throw generic;
  }

  if (!doc.passwordVault) {
    doc.passwordVault = encryptPasswordVault(inputPw);
  }
  doc.failedAttempts = 0;
  doc.lockUntil = undefined;
  doc.lastLoginAt = new Date();
  if (ip) doc.ipAddress = ip;
  await doc.save();
  return publicUser(doc);
}

/* ---------------- lupa password (khusus akun credential) ---------------- */
export async function recoverCredentialPassword({ email, ip }) {
  email = normalizeEmail(email);
  if (!validateEmail(email)) {
    throw new AuthError("Format email tidak valid.", "INVALID_EMAIL");
  }

  await connectMongo();
  const doc = await User.findOne({ email }).select("+password +passwordVault");
  if (!doc) {
    throw new AuthError("Akun dengan email tersebut tidak ditemukan.", "NOT_FOUND");
  }

  if (!doc.password) {
    const linked = (doc.providers || [])
      .map((p) => p.provider)
      .filter((p) => p && p !== "credentials");
    const via = linked.length ? linked.join(" / ") : doc.provider || "OAuth";
    throw new AuthError(
      `Akun ini terdaftar lewat ${via} dan belum memiliki password. Silakan masuk dengan tombol ${via}.`,
      "OAUTH_ONLY"
    );
  }

  let plain = null;
  let mode = "recovered";
  let dirty = false;

  if (doc.passwordVault) {
    const candidate = decryptPasswordVault(doc.passwordVault);
    if (candidate) {
      const valid = isBcryptHash(doc.password)
        ? await bcrypt.compare(candidate, doc.password)
        : safeEqual(candidate, doc.password);
      if (valid) plain = candidate;
    }
  }

  if (!plain && !isBcryptHash(doc.password)) {
    plain = String(doc.password).trim();
    doc.password = await bcrypt.hash(plain, BCRYPT_COST);
    doc.passwordVault = encryptPasswordVault(plain);
    dirty = true;
  }

  if (!plain) {
    plain = generateReadablePassword();
    doc.password = await bcrypt.hash(plain, BCRYPT_COST);
    doc.passwordVault = encryptPasswordVault(plain);
    mode = "regenerated";
    dirty = true;
  }

  if (doc.failedAttempts || doc.lockUntil) {
    doc.failedAttempts = 0;
    doc.lockUntil = undefined;
    dirty = true;
  }

  if (dirty) {
    if (ip) doc.ipAddress = ip;
    await doc.save();
  }

  return {
    mode,
    email: doc.email,
    name: doc.name || doc.email.split("@")[0],
    password: plain,
    message:
      mode === "recovered"
        ? "Password akun credential Anda ditemukan."
        : "Password lama tersimpan sebagai hash satu arah, sehingga password baru otomatis dibuat dan langsung aktif.",
  };
}

/* ---------------- OAuth ---------------- */
export async function upsertOAuthUser({ provider, providerId, email, name, image, emailVerified, ip }) {
  await connectMongo();
  providerId = String(providerId);
  email = normalizeEmail(email) || `${provider}_${providerId}@users.noreply.local`;

  let doc = await User.findOne({ providers: { $elemMatch: { provider, providerId } } });

  if (!doc && emailVerified) {
    doc = await User.findOne({ email });
    if (doc) {
      doc.providers = [...(doc.providers || []), { provider, providerId }];
      doc.emailVerified = true;
    }
  }

  let created = false;
  if (!doc) {
    try {
      created = true;
      doc = await User.create({
        email,
        name: cleanName(name, email.split("@")[0]),
        image,
        provider,
        providers: [{ provider, providerId }],
        emailVerified: !!emailVerified,
        ipAddress: ip,
      });
    } catch (err) {
      if (err?.code === 11000) {
        throw new AuthError(
          "Email ini sudah terdaftar dengan metode lain. Masuk dengan email & password terlebih dahulu.",
          "OAUTH_EMAIL_CONFLICT"
        );
      }
      throw err;
    }
  } else {
    if (!doc.image && image) doc.image = image;
    if (!doc.name && name) doc.name = cleanName(name);
  }

  doc.lastLoginAt = new Date();
  if (ip) doc.ipAddress = ip;
  await doc.save();
  if (created) notifyJoin({ name: doc.name, email: doc.email, provider });
  return publicUser(doc);
}
