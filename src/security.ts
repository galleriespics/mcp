import fs from "node:fs/promises";
import path from "node:path";
import os from "node:os";

export const MAX_UPLOAD_BYTES = 50 * 1024 * 1024; // 50 MB

export type AllowedImageMime =
  | "image/jpeg"
  | "image/png"
  | "image/webp"
  | "image/avif"
  | "image/gif";

const ALLOWED_EXTENSIONS = new Set([
  ".jpg",
  ".jpeg",
  ".png",
  ".webp",
  ".avif",
  ".gif",
]);

export const BLOCKED_DIR_SEGMENTS = new Set([
  ".ssh",
  ".gnupg",
  ".aws",
  ".kube",
  ".docker",
  ".git",
  ".svn",
  ".hg",
  ".npm",
  ".pnpm-store",
  ".config",
  ".trash",
  "$recycle.bin",
  "node_modules",
  "library",
  "keychains",
  "appdata",
  "application data",
  "local settings",
  "cookies",
]);

const BLOCKED_SYSTEM_ROOTS = [
  "/system",
  "/library",
  "/bin",
  "/sbin",
  "/usr",
  "/etc",
  "/var",
  "/private/etc",
  "/private/var",
  "/dev",
  "/proc",
  "/sys",
  "c:\\windows",
  "c:\\program files",
  "c:\\program files (x86)",
  "c:\\programdata",
];

/**
 * Resolve `~` and validate that the target directory is not a system or
 * sensitive credential folder.
 */
export async function validateSafeDirectoryPath(rawPath: string): Promise<string> {
  const trimmed = rawPath.trim();
  if (!trimmed) {
    throw new Error("Caminho da pasta não pode ser vazio.");
  }

  const expanded =
    trimmed === "~"
      ? os.homedir()
      : trimmed.startsWith("~/") || trimmed.startsWith("~\\")
        ? path.join(os.homedir(), trimmed.slice(2))
        : trimmed;

  const resolved = path.resolve(expanded);
  let real: string;
  try {
    real = await fs.realpath(resolved);
  } catch {
    throw new Error(`Pasta não encontrada: ${resolved}`);
  }

  const stat = await fs.stat(real);
  if (!stat.isDirectory()) {
    throw new Error(`O caminho informado não é uma pasta: ${real}`);
  }

  // Reject filesystem root (e.g. "/" or "C:\")
  if (path.dirname(real) === real) {
    throw new Error("Por segurança, não é permitido escanear a raiz do disco.");
  }

  // Reject home directory itself (must be a subfolder like ~/Desktop/Casamento)
  const homeReal = await fs.realpath(os.homedir()).catch(() => os.homedir());
  if (real === homeReal) {
    throw new Error(
      "Por segurança, escolha uma subpasta específica de fotos (ex: ~/Desktop/Casamento) e não a pasta raiz do usuário.",
    );
  }

  const normalizedLower = real.replace(/\\/g, "/").toLowerCase();
  const tmpReal = await fs.realpath(os.tmpdir()).catch(() => os.tmpdir());
  const tmpNorm = tmpReal.replace(/\\/g, "/").toLowerCase();
  const isInsideTmp =
    normalizedLower === tmpNorm || normalizedLower.startsWith(`${tmpNorm}/`);

  if (!isInsideTmp) {
    for (const sysRoot of BLOCKED_SYSTEM_ROOTS) {
      const rootNorm = sysRoot.replace(/\\/g, "/");
      if (normalizedLower === rootNorm || normalizedLower.startsWith(`${rootNorm}/`)) {
        throw new Error(`Acesso bloqueado por segurança à pasta de sistema: ${real}`);
      }
    }
  }

  const segments = normalizedLower.split("/").filter(Boolean);
  for (const seg of segments) {
    if (BLOCKED_DIR_SEGMENTS.has(seg)) {
      throw new Error(
        `Acesso bloqueado por segurança: pasta sensível "${seg}" não pode ser lida.`,
      );
    }
  }

  return real;
}

export function isBlockedFilename(filename: string): boolean {
  const lower = filename.toLowerCase();
  return (
    lower.startsWith(".") ||
    lower.includes(".env") ||
    lower.endsWith(".pem") ||
    lower.endsWith(".key") ||
    lower.endsWith(".p12") ||
    lower.endsWith(".pfx") ||
    lower.endsWith(".sqlite") ||
    lower.endsWith(".db")
  );
}

const MIME_TO_EXTENSIONS: Record<AllowedImageMime, readonly string[]> = {
  "image/jpeg": [".jpg", ".jpeg"],
  "image/png": [".png"],
  "image/webp": [".webp"],
  "image/avif": [".avif"],
  "image/gif": [".gif"],
};

export function doesExtensionMatchMime(ext: string, mime: AllowedImageMime): boolean {
  return MIME_TO_EXTENSIONS[mime].includes(ext.toLowerCase());
}

/**
 * Enforce that MCP RPC requests and presigned upload PUTs only ever target
 * official Galleries.pics HTTPS origins (or localhost only when explicitly opted-in for dev).
 */
export function assertTrustedGalleriesUrl(
  rawUrl: string,
  opts?: { allowLocalhost?: boolean; requiredPath?: string },
): URL {
  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new Error("URL inválida rejeitada por segurança.");
  }

  if (parsed.username || parsed.password) {
    throw new Error("Credenciais embutidas em URL não são permitidas.");
  }

  const host = parsed.hostname.toLowerCase();
  const isOfficialHttps =
    parsed.protocol === "https:" &&
    (host === "api.galleries.pics" || host.endsWith(".galleries.pics"));
  const isLocalDev =
    Boolean(opts?.allowLocalhost) &&
    parsed.protocol === "http:" &&
    (host === "localhost" || host === "127.0.0.1");

  if (!isOfficialHttps && !isLocalDev) {
    throw new Error(
      `Domínio não confiável bloqueado por segurança: ${parsed.origin}`,
    );
  }

  if (opts?.requiredPath && parsed.pathname !== opts.requiredPath) {
    throw new Error(
      `Caminho de endpoint inesperado bloqueado por segurança: ${parsed.pathname}`,
    );
  }

  return parsed;
}

/** Strip query parameters (such as one-time `?t=` upload tokens) from error messages. */
export function redactUrlSecrets(message: string): string {
  return message.replace(/\?[^\s"'<>]+/g, "?[redacted]");
}

/** Detect image MIME type from magic bytes (never trusting file extension alone). */
export function detectImageMimeFromMagicBytes(buf: Uint8Array): AllowedImageMime | null {
  if (buf.length < 12) return null;

  // JPEG: FF D8 FF
  if (buf[0] === 0xff && buf[1] === 0xd8 && buf[2] === 0xff) {
    return "image/jpeg";
  }

  // PNG: 89 50 4E 47 0D 0A 1A 0A
  if (
    buf[0] === 0x89 &&
    buf[1] === 0x50 &&
    buf[2] === 0x4e &&
    buf[3] === 0x47 &&
    buf[4] === 0x0d &&
    buf[5] === 0x0a &&
    buf[6] === 0x1a &&
    buf[7] === 0x0a
  ) {
    return "image/png";
  }

  // GIF: GIF87a or GIF89a
  if (
    buf[0] === 0x47 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x38 &&
    (buf[4] === 0x37 || buf[4] === 0x39) &&
    buf[5] === 0x61
  ) {
    return "image/gif";
  }

  // WebP: RIFF....WEBP
  if (
    buf[0] === 0x52 &&
    buf[1] === 0x49 &&
    buf[2] === 0x46 &&
    buf[3] === 0x46 &&
    buf[8] === 0x57 &&
    buf[9] === 0x45 &&
    buf[10] === 0x42 &&
    buf[11] === 0x50
  ) {
    return "image/webp";
  }

  // AVIF: ....ftypavif or ....ftypavis
  if (
    buf[4] === 0x66 &&
    buf[5] === 0x74 &&
    buf[6] === 0x79 &&
    buf[7] === 0x70 &&
    buf[8] === 0x61 &&
    buf[9] === 0x76 &&
    buf[10] === 0x69 &&
    (buf[11] === 0x66 || buf[11] === 0x73)
  ) {
    return "image/avif";
  }

  return null;
}

/** Parse width/height from image header bytes in pure JS (zero native deps). */
export function parseImageDimensions(
  buf: Uint8Array,
  mime: AllowedImageMime,
): { width: number | null; height: number | null } {
  if (mime === "image/png" && buf.length >= 24) {
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const width = view.getUint32(16, false);
    const height = view.getUint32(20, false);
    if (width > 0 && height > 0) return { width, height };
  }

  if (mime === "image/gif" && buf.length >= 10) {
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    const width = view.getUint16(6, true);
    const height = view.getUint16(8, true);
    if (width > 0 && height > 0) return { width, height };
  }

  if (mime === "image/webp" && buf.length >= 30) {
    const chunk = String.fromCharCode(buf[12], buf[13], buf[14], buf[15]);
    const view = new DataView(buf.buffer, buf.byteOffset, buf.byteLength);
    if (chunk === "VP8X") {
      const w = 1 + (buf[24] | (buf[25] << 8) | (buf[26] << 16));
      const h = 1 + (buf[27] | (buf[28] << 8) | (buf[29] << 16));
      return { width: w, height: h };
    }
    if (chunk === "VP8L" && buf.length >= 25) {
      const bits = view.getUint32(21, true);
      const w = (bits & 0x3fff) + 1;
      const h = ((bits >> 14) & 0x3fff) + 1;
      return { width: w, height: h };
    }
    if (chunk === "VP8 " && buf.length >= 30) {
      const w = view.getUint16(26, true) & 0x3fff;
      const h = view.getUint16(28, true) & 0x3fff;
      if (w > 0 && h > 0) return { width: w, height: h };
    }
  }

  if (mime === "image/jpeg") {
    let i = 2;
    while (i + 9 < buf.length) {
      if (buf[i] !== 0xff) {
        i += 1;
        continue;
      }
      const marker = buf[i + 1];
      // Skip padding 0xFF bytes
      if (marker === 0xff) {
        i += 1;
        continue;
      }
      // Standalone markers (RST, SOI, EOI, TEM)
      if (marker === 0x00 || marker === 0x01 || (marker >= 0xd0 && marker <= 0xd9)) {
        i += 2;
        continue;
      }
      const segLen = (buf[i + 2] << 8) | buf[i + 3];
      if (segLen < 2) break;
      // SOF0..SOF3, SOF5..SOF7, SOF9..SOF11, SOF13..SOF15
      const isSof =
        (marker >= 0xc0 && marker <= 0xc3) ||
        (marker >= 0xc5 && marker <= 0xc7) ||
        (marker >= 0xc9 && marker <= 0xcb) ||
        (marker >= 0xcd && marker <= 0xcf);
      if (isSof && i + 8 < buf.length) {
        const height = (buf[i + 5] << 8) | buf[i + 6];
        const width = (buf[i + 7] << 8) | buf[i + 8];
        if (width > 0 && height > 0) return { width, height };
      }
      i += 2 + segLen;
    }
  }

  return { width: null, height: null };
}

export type InspectedLocalImage = {
  path: string;
  filename: string;
  size: number;
  contentType: AllowedImageMime;
  width: number | null;
  height: number | null;
};

/**
 * Inspect a local file's header (first 64 KB only) to verify it is a real,
 * non-empty image within the 50 MB limit.
 */
export async function inspectImageFileHeader(
  filePath: string,
): Promise<InspectedLocalImage | null> {
  const filename = path.basename(filePath);
  if (isBlockedFilename(filename)) return null;

  const ext = path.extname(filename).toLowerCase();
  if (!ALLOWED_EXTENSIONS.has(ext)) return null;

  const stat = await fs.stat(filePath);
  if (!stat.isFile() || stat.size <= 0 || stat.size > MAX_UPLOAD_BYTES) {
    return null;
  }

  const headerSize = Math.min(stat.size, 64 * 1024);
  const buf = Buffer.alloc(headerSize);
  const handle = await fs.open(filePath, "r");
  try {
    const { bytesRead } = await handle.read(buf, 0, headerSize, 0);
    const slice = buf.subarray(0, bytesRead);
    const mime = detectImageMimeFromMagicBytes(slice);
    if (!mime || !doesExtensionMatchMime(ext, mime)) return null;

    const dims = parseImageDimensions(slice, mime);
    return {
      path: filePath,
      filename,
      size: stat.size,
      contentType: mime,
      width: dims.width,
      height: dims.height,
    };
  } finally {
    await handle.close();
  }
}
