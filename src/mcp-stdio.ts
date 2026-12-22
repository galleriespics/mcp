import readline from "node:readline";
import type { RemoteMcpClient, RemoteMcpToolDefinition } from "./remote-client.ts";
import { scanLocalPhotos, uploadLocalPhotos } from "./uploader.ts";

const MCP_PROTOCOL_VERSION = "2025-03-26";
const HIDDEN_REMOTE_TOOLS = new Set([
  "presign_photo_uploads",
  "confirm_photo_uploads",
]);

export const LOCAL_UPLOAD_TOOLS: readonly RemoteMcpToolDefinition[] = [
  {
    name: "scan_local_photos",
    description:
      "Escaneia uma pasta local no computador do fotógrafo e lista apenas imagens válidas (JPEG, PNG, WebP, AVIF, GIF validadas por magic bytes, máx. 50 MB), sem enviar nem ler conteúdo de arquivos não-imagem.",
    annotations: {
      readOnlyHint: true,
      destructiveHint: false,
      idempotentHint: true,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["directory"],
      properties: {
        directory: {
          type: "string",
          description: "Caminho da pasta local (ex: ~/Desktop/Casamento_Ana).",
        },
        recursive: {
          type: "boolean",
          description: "Se true, inclui subpastas (padrão false).",
        },
        limit: {
          type: "integer",
          minimum: 1,
          maximum: 100,
          description: "Máximo de fotos a listar (padrão 100).",
        },
      },
    },
  },
  {
    name: "upload_local_photos",
    description:
      "Envia até 100 fotos válidas de uma pasta local para uma galeria no Galleries.pics via streaming direto ao R2 (zero RAM, validação de magic bytes, anti-duplicidade e cota do plano). Em galerias já publicadas, as novas fotos entram ocultas (rascunho) por segurança.",
    annotations: {
      readOnlyHint: false,
      destructiveHint: false,
      idempotentHint: false,
      openWorldHint: false,
    },
    inputSchema: {
      type: "object",
      additionalProperties: false,
      required: ["directory", "gallery_id"],
      properties: {
        directory: {
          type: "string",
          description: "Caminho da pasta local com as fotos.",
        },
        gallery_id: {
          type: "string",
          description: "UUID, short_id ou slug da galeria de destino.",
        },
        section_id: {
          type: "string",
          description: "UUID opcional da seção de destino.",
        },
        recursive: {
          type: "boolean",
          description: "Se true, inclui subpastas (padrão false).",
        },
        max_files: {
          type: "integer",
          minimum: 1,
          maximum: 100,
          description: "Limite de fotos neste lote (padrão 100).",
        },
        concurrency: {
          type: "integer",
          minimum: 1,
          maximum: 5,
          description: "Uploads simultâneos (padrão 3).",
        },
      },
    },
  },
];

type JsonRpcRequest = {
  jsonrpc?: string;
  id?: string | number | null;
  method?: string;
  params?: Record<string, unknown>;
};

export function createMcpStdioHandler(opts: {
  remote: RemoteMcpClient;
  fetchImpl?: typeof fetch;
  version?: string;
}) {
  let cachedRemoteTools: RemoteMcpToolDefinition[] | null = null;

  async function getAllTools(): Promise<RemoteMcpToolDefinition[]> {
    if (!cachedRemoteTools) {
      const remoteTools = await opts.remote.listTools();
      cachedRemoteTools = remoteTools.filter((t) => !HIDDEN_REMOTE_TOOLS.has(t.name));
    }
    return [...LOCAL_UPLOAD_TOOLS, ...cachedRemoteTools];
  }

  async function handleMessage(msg: JsonRpcRequest): Promise<unknown | null> {
    if (!msg || msg.jsonrpc !== "2.0" || typeof msg.method !== "string") {
      return {
        jsonrpc: "2.0",
        id: msg?.id ?? null,
        error: { code: -32600, message: "Invalid JSON-RPC 2.0 Request" },
      };
    }

    const hasId = msg.id !== undefined;
    const id = msg.id ?? null;

    if (!hasId && msg.method.startsWith("notifications/")) {
      return null;
    }

    switch (msg.method) {
      case "initialize":
        return {
          jsonrpc: "2.0",
          id,
          result: {
            protocolVersion: MCP_PROTOCOL_VERSION,
            capabilities: {
              tools: { listChanged: false },
            },
            serverInfo: {
              name: "galleries-pics-mcp",
              version: opts.version ?? "1.0.0",
            },
            instructions:
              "Conector oficial local do Galleries.pics. Use scan_local_photos ou upload_local_photos para enviar imagens de pastas locais com streaming seguro e validação de magic bytes.",
          },
        };

      case "ping":
        return { jsonrpc: "2.0", id, result: {} };

      case "tools/list": {
        try {
          const tools = await getAllTools();
          return { jsonrpc: "2.0", id, result: { tools } };
        } catch (err) {
          return {
            jsonrpc: "2.0",
            id,
            error: {
              code: -32000,
              message: err instanceof Error ? err.message : String(err),
            },
          };
        }
      }

      case "tools/call": {
        const name = typeof msg.params?.name === "string" ? msg.params.name : "";
        const args =
          msg.params?.arguments && typeof msg.params.arguments === "object"
            ? (msg.params.arguments as Record<string, unknown>)
            : {};

        if (!name || HIDDEN_REMOTE_TOOLS.has(name)) {
          return {
            jsonrpc: "2.0",
            id,
            error: { code: -32601, message: `Tool not available: ${name || "unknown"}` },
          };
        }

        try {
          let result: unknown;
          if (name === "scan_local_photos") {
            result = await scanLocalPhotos({
              directory: String(args.directory ?? ""),
              recursive: typeof args.recursive === "boolean" ? args.recursive : false,
              limit: typeof args.limit === "number" ? args.limit : undefined,
            });
          } else if (name === "upload_local_photos") {
            result = await uploadLocalPhotos(
              {
                directory: String(args.directory ?? ""),
                gallery_id: String(args.gallery_id ?? ""),
                section_id:
                  typeof args.section_id === "string" ? args.section_id : undefined,
                recursive: typeof args.recursive === "boolean" ? args.recursive : false,
                max_files: typeof args.max_files === "number" ? args.max_files : undefined,
                concurrency:
                  typeof args.concurrency === "number" ? args.concurrency : undefined,
              },
              opts.remote,
              opts.fetchImpl,
            );
          } else {
            result = await opts.remote.callTool(name, args);
          }

          return {
            jsonrpc: "2.0",
            id,
            result: {
              content: [
                {
                  type: "text",
                  text: JSON.stringify(result, null, 2),
                },
              ],
            },
          };
        } catch (err) {
          return {
            jsonrpc: "2.0",
            id,
            result: {
              isError: true,
              content: [
                {
                  type: "text",
                  text: err instanceof Error ? err.message : String(err),
                },
              ],
            },
          };
        }
      }

      default:
        return {
          jsonrpc: "2.0",
          id,
          error: { code: -32601, message: `Method not found: ${msg.method}` },
        };
    }
  }

  function startStdioLoop() {
    const rl = readline.createInterface({
      input: process.stdin,
      crlfDelay: Infinity,
    });

    rl.on("line", async (line) => {
      if (line.length > 256 * 1024) {
        process.stdout.write(
          JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32600, message: "Request payload too large" },
          }) + "\n",
        );
        return;
      }
      const trimmed = line.trim();
      if (!trimmed) return;
      let parsed: JsonRpcRequest;
      try {
        parsed = JSON.parse(trimmed) as JsonRpcRequest;
      } catch {
        process.stdout.write(
          JSON.stringify({
            jsonrpc: "2.0",
            id: null,
            error: { code: -32700, message: "Parse error" },
          }) + "\n",
        );
        return;
      }

      const response = await handleMessage(parsed);
      if (response !== null) {
        process.stdout.write(JSON.stringify(response) + "\n");
      }
    });
  }

  return {
    handleMessage,
    startStdioLoop,
  };
}
