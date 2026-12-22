import fsSync from "node:fs";
import fs from "node:fs/promises";
import path from "node:path";
import { Readable } from "node:stream";
import {
  assertTrustedGalleriesUrl,
  BLOCKED_DIR_SEGMENTS,
  inspectImageFileHeader,
  type InspectedLocalImage,
  redactUrlSecrets,
  validateSafeDirectoryPath,
} from "./security.ts";
import type { RemoteMcpClient } from "./remote-client.ts";

const BATCH_SIZE = 20;
const MAX_FILES_PER_CALL = 100;
const DEFAULT_CONCURRENCY = 3;
const MAX_RECURSION_DEPTH = 5;

export type ScanLocalPhotosResult = {
  directory: string;
  total_valid_images: number;
  skipped_non_images_or_oversized: number;
  truncated_at_limit: boolean;
  total_bytes: number;
  files: Array<{
    filename: string;
    size_bytes: number;
    content_type: string;
    width: number | null;
    height: number | null;
  }>;
};

async function collectImages(
  dir: string,
  opts: { recursive: boolean; limit: number },
): Promise<{
  images: InspectedLocalImage[];
  skipped: number;
  truncated: boolean;
}> {
  const images: InspectedLocalImage[] = [];
  let skipped = 0;
  let truncated = false;

  async function walk(currentDir: string, depth: number): Promise<void> {
    if (truncated || depth > MAX_RECURSION_DEPTH) return;
    const entries = await fs.readdir(currentDir, { withFileTypes: true });
    entries.sort((a, b) => a.name.localeCompare(b.name));

    for (const entry of entries) {
      if (truncated) break;
      if (entry.name.startsWith(".") || entry.isSymbolicLink()) {
        skipped += 1;
        continue;
      }
      const fullPath = path.join(currentDir, entry.name);
      if (entry.isDirectory()) {
        if (opts.recursive && !BLOCKED_DIR_SEGMENTS.has(entry.name.toLowerCase())) {
          await walk(fullPath, depth + 1);
        }
        continue;
      }
      if (!entry.isFile()) {
        skipped += 1;
        continue;
      }
      const inspected = await inspectImageFileHeader(fullPath).catch(() => null);
      if (!inspected) {
        skipped += 1;
        continue;
      }
      if (images.length >= opts.limit) {
        truncated = true;
        break;
      }
      images.push(inspected);
    }
  }

  await walk(dir, 0);
  return { images, skipped, truncated };
}

export async function scanLocalPhotos(args: {
  directory: string;
  recursive?: boolean;
  limit?: number;
}): Promise<ScanLocalPhotosResult> {
  const safeDir = await validateSafeDirectoryPath(args.directory);
  const limit = Math.max(1, Math.min(args.limit ?? MAX_FILES_PER_CALL, MAX_FILES_PER_CALL));
  const { images, skipped, truncated } = await collectImages(safeDir, {
    recursive: Boolean(args.recursive),
    limit,
  });

  return {
    directory: safeDir,
    total_valid_images: images.length,
    skipped_non_images_or_oversized: skipped,
    truncated_at_limit: truncated,
    total_bytes: images.reduce((sum, img) => sum + img.size, 0),
    files: images.map((img) => ({
      filename: img.filename,
      size_bytes: img.size,
      content_type: img.contentType,
      width: img.width,
      height: img.height,
    })),
  };
}

/**
 * Stream a file directly from disk to the presigned /api/public/r2-upload URL
 * without buffering the file in RAM.
 */
async function streamFileToPresignedUrl(
  filePath: string,
  size: number,
  contentType: string,
  uploadUrl: string,
  fetchImpl: typeof fetch,
  allowLocalhost = false,
): Promise<void> {
  assertTrustedGalleriesUrl(uploadUrl, {
    allowLocalhost,
    requiredPath: "/api/public/r2-upload",
  });
  let lastError: Error | null = null;
  for (let attempt = 0; attempt < 2; attempt++) {
    const nodeStream = fsSync.createReadStream(filePath);
    const webStream = Readable.toWeb(nodeStream) as unknown as BodyInit;
    try {
      const init: RequestInit & { duplex: "half" } = {
        method: "PUT",
        headers: {
          "Content-Type": contentType,
          "Content-Length": String(size),
        },
        body: webStream,
        duplex: "half",
        redirect: "error",
        signal: AbortSignal.timeout(120_000),
      };
      const res = await fetchImpl(uploadUrl, init);
      if (res.ok) return;
      const bodyText = redactUrlSecrets((await res.text().catch(() => "")).slice(0, 200));
      // 4xx errors are deterministic (expired token, key used, mismatch) — don't retry
      if (res.status >= 400 && res.status < 500) {
        throw new Error(`Upload falhou (HTTP ${res.status}): ${bodyText || "client_error"}`);
      }
      lastError = new Error(`Upload falhou (HTTP ${res.status}): ${bodyText}`);
    } catch (err) {
      nodeStream.destroy();
      const rawMsg = err instanceof Error ? err.message : String(err);
      lastError = new Error(redactUrlSecrets(rawMsg));
      if (lastError.message.includes("HTTP 4")) throw lastError;
    }
  }
  throw lastError ?? new Error("Upload falhou após retentativa");
}

async function runWithConcurrency<T, R>(
  items: readonly T[],
  concurrency: number,
  fn: (item: T) => Promise<R>,
): Promise<R[]> {
  const results: R[] = new Array(items.length);
  let idx = 0;
  async function worker() {
    while (idx < items.length) {
      const current = idx++;
      results[current] = await fn(items[current]);
    }
  }
  const count = Math.min(concurrency, items.length);
  await Promise.all(Array.from({ length: count }, () => worker()));
  return results;
}

export async function uploadLocalPhotos(
  args: {
    directory: string;
    gallery_id: string;
    section_id?: string;
    recursive?: boolean;
    max_files?: number;
    concurrency?: number;
  },
  remote: RemoteMcpClient,
  fetchImpl: typeof fetch = fetch,
): Promise<{
  gallery_id: string;
  directory: string;
  scanned_count: number;
  uploaded_count: number;
  skipped_duplicates_count: number;
  failed_count: number;
  published_as_draft: boolean;
  truncated_at_limit: boolean;
  uploaded: Array<{ id: string; original_filename: string; size_bytes: number }>;
  skipped_duplicates: Array<{ filename: string; reason: string }>;
  failed: Array<{ filename: string; error: string }>;
}> {
  const safeDir = await validateSafeDirectoryPath(args.directory);
  const maxFiles = Math.max(
    1,
    Math.min(args.max_files ?? MAX_FILES_PER_CALL, MAX_FILES_PER_CALL),
  );
  const concurrency = Math.max(1, Math.min(args.concurrency ?? DEFAULT_CONCURRENCY, 5));

  const { images, truncated } = await collectImages(safeDir, {
    recursive: Boolean(args.recursive),
    limit: maxFiles,
  });

  if (images.length === 0) {
    return {
      gallery_id: args.gallery_id,
      directory: safeDir,
      scanned_count: 0,
      uploaded_count: 0,
      skipped_duplicates_count: 0,
      failed_count: 0,
      published_as_draft: false,
      truncated_at_limit: false,
      uploaded: [],
      skipped_duplicates: [],
      failed: [],
    };
  }

  const allowLocalhost = process.env.GALLERIES_MCP_ALLOW_LOCALHOST === "1";
  const byFilename = new Map<string, InspectedLocalImage>();
  const uniqueImages: InspectedLocalImage[] = [];
  const seenLower = new Set<string>();
  const skippedDuplicates: Array<{ filename: string; reason: string }> = [];

  for (const img of images) {
    const lower = img.filename.toLowerCase();
    if (seenLower.has(lower)) {
      skippedDuplicates.push({
        filename: img.filename,
        reason: "duplicate_local_filename",
      });
      continue;
    }
    seenLower.add(lower);
    uniqueImages.push(img);
    byFilename.set(img.filename, img);
  }

  const uploaded: Array<{ id: string; original_filename: string; size_bytes: number }> = [];
  const failed: Array<{ filename: string; error: string }> = [];
  let resolvedGalleryId = args.gallery_id;
  let publishedAsDraft = false;

  for (let i = 0; i < uniqueImages.length; i += BATCH_SIZE) {
    const batch = uniqueImages.slice(i, i + BATCH_SIZE);

    const presignRes = await remote.callTool<{
      gallery_id: string;
      uploads: Array<{
        filename: string;
        key: string;
        content_type: string;
        upload_url: string;
      }>;
      skipped_duplicates?: Array<{ filename: string; reason: string }>;
    }>("presign_photo_uploads", {
      gallery_id: resolvedGalleryId,
      files: batch.map((b) => ({
        filename: b.filename,
        content_type: b.contentType,
        size: b.size,
      })),
    });

    resolvedGalleryId = presignRes.gallery_id || resolvedGalleryId;
    if (Array.isArray(presignRes.skipped_duplicates)) {
      skippedDuplicates.push(...presignRes.skipped_duplicates);
    }

    const toUpload = presignRes.uploads ?? [];
    if (toUpload.length === 0) continue;

    const putResults = await runWithConcurrency(toUpload, concurrency, async (item) => {
      const local = byFilename.get(item.filename);
      if (!local) {
        return { ok: false as const, filename: item.filename, error: "local_file_missing" };
      }
      try {
        await streamFileToPresignedUrl(
          local.path,
          local.size,
          item.content_type,
          item.upload_url,
          fetchImpl,
          allowLocalhost,
        );
        return { ok: true as const, item, local };
      } catch (err) {
        return {
          ok: false as const,
          filename: item.filename,
          error: err instanceof Error ? err.message : String(err),
        };
      }
    });

    const readyToConfirm: Array<{
      key: string;
      original_filename: string;
      width: number | null;
      height: number | null;
    }> = [];

    for (const r of putResults) {
      if (r.ok) {
        readyToConfirm.push({
          key: r.item.key,
          original_filename: r.local.filename,
          width: r.local.width,
          height: r.local.height,
        });
      } else {
        failed.push({ filename: r.filename, error: r.error });
      }
    }

    if (readyToConfirm.length > 0) {
      const confirmRes = await remote.callTool<{
        published_as_draft?: boolean;
        inserted?: Array<{ id: string; original_filename: string; size_bytes: number }>;
        skipped_duplicates?: Array<{ original_filename: string; reason: string }>;
        failed?: Array<{ original_filename: string; error: string }>;
      }>("confirm_photo_uploads", {
        gallery_id: resolvedGalleryId,
        ...(args.section_id ? { section_id: args.section_id } : {}),
        photos: readyToConfirm,
      });

      if (confirmRes.published_as_draft) publishedAsDraft = true;
      if (Array.isArray(confirmRes.inserted)) uploaded.push(...confirmRes.inserted);
      if (Array.isArray(confirmRes.skipped_duplicates)) {
        for (const d of confirmRes.skipped_duplicates) {
          skippedDuplicates.push({ filename: d.original_filename, reason: d.reason });
        }
      }
      if (Array.isArray(confirmRes.failed)) {
        for (const f of confirmRes.failed) {
          failed.push({ filename: f.original_filename, error: f.error });
        }
      }
    }
  }

  return {
    gallery_id: resolvedGalleryId,
    directory: safeDir,
    scanned_count: images.length,
    uploaded_count: uploaded.length,
    skipped_duplicates_count: skippedDuplicates.length,
    failed_count: failed.length,
    published_as_draft: publishedAsDraft,
    truncated_at_limit: truncated,
    uploaded,
    skipped_duplicates: skippedDuplicates,
    failed,
  };
}
