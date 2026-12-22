import { assertTrustedGalleriesUrl, redactUrlSecrets } from "./security.ts";

export type RemoteMcpToolDefinition = {
  name: string;
  description: string;
  annotations?: Record<string, unknown>;
  inputSchema: Record<string, unknown>;
};

export interface RemoteMcpClient {
  listTools(): Promise<RemoteMcpToolDefinition[]>;
  callTool<T = unknown>(name: string, args: Record<string, unknown>): Promise<T>;
}

export const DEFAULT_MCP_URL = "https://api.galleries.pics/api/public/mcp";

export function createRemoteMcpClient(opts: {
  token: string;
  endpointUrl?: string;
  allowLocalhost?: boolean;
  fetchImpl?: typeof fetch;
}): RemoteMcpClient {
  const token = opts.token.trim();
  const endpointUrl = assertTrustedGalleriesUrl(
    (opts.endpointUrl || DEFAULT_MCP_URL).trim(),
    {
      allowLocalhost: opts.allowLocalhost,
      requiredPath: "/api/public/mcp",
    },
  ).toString();
  const fetchFn = opts.fetchImpl ?? fetch;
  let nextId = 1;

  async function rpc<T>(method: string, params?: Record<string, unknown>): Promise<T> {
    const id = nextId++;
    let res: Response;
    try {
      res = await fetchFn(endpointUrl, {
        method: "POST",
        headers: {
          "Content-Type": "application/json",
          Authorization: `Bearer ${token}`,
        },
        body: JSON.stringify({
          jsonrpc: "2.0",
          id,
          method,
          params: params ?? {},
        }),
        redirect: "error",
        signal: AbortSignal.timeout(30_000),
      });
    } catch (err) {
      const msg = err instanceof Error ? err.message : String(err);
      throw new Error(redactUrlSecrets(msg));
    }

    const data = (await res.json().catch(() => null)) as
      | {
          result?: T;
          error?: { code: number; message: string };
        }
      | null;

    if (!res.ok) {
      const msg = data?.error?.message || `HTTP ${res.status} from Galleries.pics MCP`;
      throw new Error(msg);
    }
    if (data?.error) {
      throw new Error(data.error.message || `MCP error ${data.error.code}`);
    }
    if (!data || data.result === undefined) {
      throw new Error("Resposta inválida do servidor MCP remoto.");
    }
    return data.result;
  }

  return {
    async listTools(): Promise<RemoteMcpToolDefinition[]> {
      const res = await rpc<{ tools: RemoteMcpToolDefinition[] }>("tools/list");
      return res.tools ?? [];
    },

    async callTool<T = unknown>(
      name: string,
      args: Record<string, unknown>,
    ): Promise<T> {
      const res = await rpc<{
        content?: Array<{ type: string; text?: string }>;
        isError?: boolean;
      }>("tools/call", {
        name,
        arguments: args,
      });

      const text = res.content?.[0]?.text ?? "";
      if (res.isError) {
        throw new Error(text || `Erro ao executar tool remota ${name}`);
      }
      if (!text) return {} as T;
      try {
        return JSON.parse(text) as T;
      } catch {
        return text as unknown as T;
      }
    },
  };
}
