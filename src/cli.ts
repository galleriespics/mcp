#!/usr/bin/env node
import { createRemoteMcpClient, DEFAULT_MCP_URL } from "./remote-client.ts";
import { createMcpStdioHandler } from "./mcp-stdio.ts";

const argv = process.argv.slice(2);

if (argv.includes("-v") || argv.includes("--version")) {
  process.stdout.write("1.0.0\n");
  process.exit(0);
}

if (argv.includes("-h") || argv.includes("--help")) {
  process.stdout.write(
    [
      "@galleries-pics/mcp — Conector MCP oficial do Galleries.pics",
      "",
      "Uso:",
      "  GALLERIES_MCP_TOKEN=gp_mcp_... npx -y @galleries-pics/mcp",
      "",
      "Variáveis de ambiente:",
      "  GALLERIES_MCP_TOKEN   Token MCP gerado em Configurações > IA / MCP (obrigatório)",
      `  GALLERIES_MCP_URL     Endpoint MCP oficial (padrão: ${DEFAULT_MCP_URL})`,
      "",
    ].join("\n"),
  );
  process.exit(0);
}

if (argv.some((a) => a.startsWith("--token"))) {
  process.stderr.write(
    "[galleries-pics-mcp] Por segurança, não passe o token via argumento CLI (--token fica visível em `ps`). Use a variável de ambiente GALLERIES_MCP_TOKEN.\n",
  );
  process.exit(1);
}

const token = (process.env.GALLERIES_MCP_TOKEN ?? "").trim();
if (!/^gp_mcp_[0-9a-f]{48}$/.test(token)) {
  process.stderr.write(
    "[galleries-pics-mcp] Erro: defina GALLERIES_MCP_TOKEN válido (formato gp_mcp_<48 hex>).\n",
  );
  process.exit(1);
}

const endpointUrl = (process.env.GALLERIES_MCP_URL ?? DEFAULT_MCP_URL).trim();
const allowLocalhost = process.env.GALLERIES_MCP_ALLOW_LOCALHOST === "1";

try {
  const remote = createRemoteMcpClient({
    token,
    endpointUrl,
    allowLocalhost,
  });

  const server = createMcpStdioHandler({
    remote,
    version: "1.0.0",
  });

  server.startStdioLoop();
} catch (err) {
  process.stderr.write(
    `[galleries-pics-mcp] Erro ao iniciar: ${err instanceof Error ? err.message : String(err)}\n`,
  );
  process.exit(1);
}
