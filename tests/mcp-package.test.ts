import { describe, it } from "node:test";
import assert from "node:assert/strict";
import fs from "node:fs/promises";
import os from "node:os";
import path from "node:path";

import {
  assertTrustedGalleriesUrl,
  detectImageMimeFromMagicBytes,
  parseImageDimensions,
  redactUrlSecrets,
  validateSafeDirectoryPath,
  inspectImageFileHeader,
} from "../src/security.ts";
import { scanLocalPhotos, uploadLocalPhotos } from "../src/uploader.ts";
import { createMcpStdioHandler } from "../src/mcp-stdio.ts";
import { createRemoteMcpClient, type RemoteMcpClient } from "../src/remote-client.ts";

function makeMinimalJpeg(width = 1920, height = 1080): Buffer {
  // SOI + SOF0 (width x height) + EOI
  return Buffer.from([
    0xff, 0xd8, // SOI
    0xff, 0xc0, // SOF0
    0x00, 0x0b, // length 11
    0x08, // 8-bit precision
    (height >> 8) & 0xff,
    height & 0xff,
    (width >> 8) & 0xff,
    width & 0xff,
    0x03, // 3 components
    0x01, 0x11, 0x00,
    0x02, 0x11, 0x00,
    0x03, 0x11, 0x00,
    0xff, 0xd9, // EOI
  ]);
}

function makeMinimalPng(width = 800, height = 600): Buffer {
  const buf = Buffer.alloc(24);
  // PNG signature
  Buffer.from([0x89, 0x50, 0x4e, 0x47, 0x0d, 0x0a, 0x1a, 0x0a]).copy(buf, 0);
  // IHDR chunk length & type
  buf.writeUInt32BE(13, 8);
  buf.write("IHDR", 12, "ascii");
  buf.writeUInt32BE(width, 16);
  buf.writeUInt32BE(height, 20);
  return buf;
}

describe("@galleries-pics/mcp security & magic bytes", () => {
  it("detects real image magic bytes and rejects spoofed text files", () => {
    assert.equal(detectImageMimeFromMagicBytes(makeMinimalJpeg()), "image/jpeg");
    assert.equal(detectImageMimeFromMagicBytes(makeMinimalPng()), "image/png");
    assert.equal(
      detectImageMimeFromMagicBytes(Buffer.from("SECRET_API_KEY=123456")),
      null,
    );
  });

  it("parses JPEG and PNG dimensions from headers", () => {
    const jpg = makeMinimalJpeg(3840, 2160);
    assert.deepEqual(parseImageDimensions(jpg, "image/jpeg"), {
      width: 3840,
      height: 2160,
    });

    const png = makeMinimalPng(1200, 900);
    assert.deepEqual(parseImageDimensions(png, "image/png"), {
      width: 1200,
      height: 900,
    });
  });

  it("blocks root, home root, and sensitive folders (.ssh, .git, node_modules)", async () => {
    await assert.rejects(() => validateSafeDirectoryPath("/"), /raiz do disco/i);
    await assert.rejects(() => validateSafeDirectoryPath("~"), /subpasta específica/i);

    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), "gp-mcp-sec-"));
    try {
      const sshDir = path.join(tmp, ".ssh");
      const gitDir = path.join(tmp, ".git");
      const nmDir = path.join(tmp, "node_modules");
      const safeDir = path.join(tmp, "Casamento_Ana");
      await fs.mkdir(sshDir);
      await fs.mkdir(gitDir);
      await fs.mkdir(nmDir);
      await fs.mkdir(safeDir);

      await assert.rejects(() => validateSafeDirectoryPath(sshDir), /bloqueado/i);
      await assert.rejects(() => validateSafeDirectoryPath(gitDir), /bloqueado/i);
      await assert.rejects(() => validateSafeDirectoryPath(nmDir), /bloqueado/i);

      const resolved = await validateSafeDirectoryPath(safeDir);
      assert.equal(resolved, await fs.realpath(safeDir));

      const libDir = path.join(tmp, "Library");
      await fs.mkdir(libDir);
      await assert.rejects(() => validateSafeDirectoryPath(libDir), /bloqueado/i);
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });

  it("blocks token exfiltration to untrusted domains and redacts query tokens", () => {
    assert.throws(
      () => assertTrustedGalleriesUrl("https://evil.example.com/api/public/mcp"),
      /Domínio não confiável/i,
    );
    assert.throws(
      () => assertTrustedGalleriesUrl("http://api.galleries.pics/api/public/mcp"),
      /Domínio não confiável/i,
    );
    assert.throws(
      () =>
        assertTrustedGalleriesUrl("https://api.galleries.pics/wrong-path", {
          requiredPath: "/api/public/r2-upload",
        }),
      /Caminho de endpoint inesperado/i,
    );
    assert.throws(
      () =>
        createRemoteMcpClient({
          token: "gp_mcp_" + "a".repeat(48),
          endpointUrl: "https://attacker.com/api/public/mcp",
        }),
      /Domínio não confiável/i,
    );
    assert.equal(
      redactUrlSecrets("Failed PUT https://api.galleries.pics/api/public/r2-upload?t=secret123"),
      "Failed PUT https://api.galleries.pics/api/public/r2-upload?[redacted]",
    );
  });

  it("rejects extension-vs-magic-bytes mismatch (e.g. JPEG bytes named .png)", async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), "gp-mcp-mismatch-"));
    try {
      const mismatchFile = path.join(tmp, "disguised.png");
      await fs.writeFile(mismatchFile, makeMinimalJpeg(800, 600));
      assert.equal(await inspectImageFileHeader(mismatchFile), null);
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });
});

describe("@galleries-pics/mcp scanner & streaming uploader", () => {
  it("scans only valid images and ignores .env, txt, and spoofed .jpg", async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), "gp-mcp-scan-"));
    try {
      await fs.writeFile(path.join(tmp, "foto1.jpg"), makeMinimalJpeg(2000, 1333));
      await fs.writeFile(path.join(tmp, "foto2.png"), makeMinimalPng(1000, 500));
      await fs.writeFile(path.join(tmp, "fake.jpg"), "not a real jpeg");
      await fs.writeFile(path.join(tmp, ".env"), "SECRET=abc");
      await fs.writeFile(path.join(tmp, "readme.txt"), "hello");

      const fakeCheck = await inspectImageFileHeader(path.join(tmp, "fake.jpg"));
      assert.equal(fakeCheck, null);

      const scan = await scanLocalPhotos({ directory: tmp });
      assert.equal(scan.total_valid_images, 2);
      assert.equal(scan.skipped_non_images_or_oversized, 3);
      assert.deepEqual(
        scan.files.map((f) => f.filename),
        ["foto1.jpg", "foto2.png"],
      );
      assert.equal(scan.files[0].width, 2000);
      assert.equal(scan.files[0].height, 1333);
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });

  it("streams files to presigned URLs and confirms uploads in batches", async () => {
    const tmp = await fs.mkdtemp(path.join(os.tmpdir(), "gp-mcp-up-"));
    try {
      await fs.writeFile(path.join(tmp, "01.jpg"), makeMinimalJpeg(1600, 1200));
      await fs.writeFile(path.join(tmp, "02.jpg"), makeMinimalJpeg(1600, 1200));

      const calls: Array<{ name: string; args: Record<string, unknown> }> = [];
      const putUrls: string[] = [];
      const putBytes: number[] = [];

      const mockRemote: RemoteMcpClient = {
        async listTools() {
          return [];
        },
        async callTool<T>(name: string, args: Record<string, unknown>): Promise<T> {
          calls.push({ name, args });
          if (name === "presign_photo_uploads") {
            return {
              gallery_id: "gal-uuid-1",
              uploads: [
                {
                  filename: "01.jpg",
                  key: "p1/gal-uuid-1/ph1/original.jpg",
                  content_type: "image/jpeg",
                  upload_url: "https://api.galleries.pics/api/public/r2-upload?t=tok1",
                },
              ],
              skipped_duplicates: [
                { filename: "02.jpg", reason: "duplicate_filename" },
              ],
            } as T;
          }
          if (name === "confirm_photo_uploads") {
            return {
              published_as_draft: true,
              inserted: [
                { id: "ph1", original_filename: "01.jpg", size_bytes: 23 },
              ],
              skipped_duplicates: [],
              failed: [],
            } as T;
          }
          throw new Error(`Unexpected tool ${name}`);
        },
      };

      const mockFetch = (async (input: RequestInfo | URL, init?: RequestInit) => {
        putUrls.push(String(input));
        assert.equal(init?.method, "PUT");
        const body = init?.body as ReadableStream<Uint8Array>;
        const reader = body.getReader();
        let total = 0;
        while (true) {
          const { done, value } = await reader.read();
          if (done) break;
          total += value.byteLength;
        }
        putBytes.push(total);
        return new Response(null, { status: 200 });
      }) as typeof fetch;

      const res = await uploadLocalPhotos(
        { directory: tmp, gallery_id: "casamento-ana" },
        mockRemote,
        mockFetch,
      );

      assert.equal(res.gallery_id, "gal-uuid-1");
      assert.equal(res.uploaded_count, 1);
      assert.equal(res.skipped_duplicates_count, 1);
      assert.equal(res.failed_count, 0);
      assert.equal(res.published_as_draft, true);
      assert.deepEqual(putUrls, [
        "https://api.galleries.pics/api/public/r2-upload?t=tok1",
      ]);
      assert.deepEqual(putBytes, [23]);
      assert.equal(calls.length, 2);
      assert.equal(calls[0].name, "presign_photo_uploads");
      assert.equal(calls[1].name, "confirm_photo_uploads");
    } finally {
      await fs.rm(tmp, { recursive: true, force: true });
    }
  });
});

describe("@galleries-pics/mcp stdio JSON-RPC handler", () => {
  it("merges local upload tools with remote tools and hides raw presign/confirm", async () => {
    const mockRemote: RemoteMcpClient = {
      async listTools() {
        return [
          {
            name: "list_galleries",
            description: "List galleries",
            inputSchema: { type: "object" },
          },
          {
            name: "presign_photo_uploads",
            description: "Internal",
            inputSchema: { type: "object" },
          },
          {
            name: "confirm_photo_uploads",
            description: "Internal",
            inputSchema: { type: "object" },
          },
        ];
      },
      async callTool<T>(name: string): Promise<T> {
        return { ok: true, name } as T;
      },
    };

    const handler = createMcpStdioHandler({ remote: mockRemote });

    const initRes = (await handler.handleMessage({
      jsonrpc: "2.0",
      id: 1,
      method: "initialize",
    })) as any;
    assert.equal(initRes.result.serverInfo.name, "galleries-pics-mcp");

    const listRes = (await handler.handleMessage({
      jsonrpc: "2.0",
      id: 2,
      method: "tools/list",
    })) as any;
    const names = listRes.result.tools.map((t: any) => t.name);
    assert.deepEqual(names, [
      "scan_local_photos",
      "upload_local_photos",
      "list_galleries",
    ]);

    const callRes = (await handler.handleMessage({
      jsonrpc: "2.0",
      id: 3,
      method: "tools/call",
      params: { name: "list_galleries", arguments: {} },
    })) as any;
    assert.equal(JSON.parse(callRes.result.content[0].text).ok, true);

    const hiddenCallRes = (await handler.handleMessage({
      jsonrpc: "2.0",
      id: 4,
      method: "tools/call",
      params: { name: "presign_photo_uploads", arguments: {} },
    })) as any;
    assert.equal(hiddenCallRes.error.code, -32601);
  });
});
