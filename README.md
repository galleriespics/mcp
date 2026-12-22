# `@galleries-pics/mcp`

Conector MCP oficial do **Galleries.pics** para Claude Desktop, Cursor, Windsurf e Antigravity com **upload direto de pastas locais** via streaming seguro (zero RAM).

## Segurança & Blindagens

- **Validação por magic bytes:** lê apenas os primeiros 64 KB do arquivo para confirmar que é JPEG, PNG, WebP, AVIF ou GIF real (até 50 MB). Nunca envia `.env`, chaves, PDFs ou arquivos ocultos.
- **Bloqueio de pastas sensíveis:** impede acesso à raiz do disco, pasta raiz do usuário (`~`), pastas de sistema (`/System`, `/Windows`, etc.) e diretórios sensíveis (`.ssh`, `.git`, `.aws`, `node_modules`, etc.).
- **Zero RAM no upload:** transmite os arquivos direto do disco via `fs.createReadStream` para a URL pré-assinada HMAC (`/api/public/r2-upload`).
- **Rascunho automático em galerias publicadas:** se a galeria já estiver publicada, novas fotos enviadas pela IA entram ocultas (`published_at = null`) até revisão do fotógrafo.

## Configuração (Claude Desktop / Cursor)

```json
{
  "mcpServers": {
    "galleries-pics": {
      "command": "npx",
      "args": ["-y", "@galleries-pics/mcp"],
      "env": {
        "GALLERIES_MCP_TOKEN": "gp_mcp_seu_token_aqui"
      }
    }
  }
}
```

Gere seu token em **Configurações → IA / MCP** no painel do Galleries.pics (disponível nos planos Pro e Studio).
