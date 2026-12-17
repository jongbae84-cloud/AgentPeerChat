// Deployed Worker entry (wrangler.jsonc "main"). It serves the existing app from
// ./cloudflare unchanged, and adds the optional remote MCP connector (/mcp plus its
// OAuth endpoints) only when the OAUTH_KV binding exists. The connector module is
// imported lazily so requests to the app never evaluate its dependencies.
import app, { MailboxHub } from './cloudflare';
import type { Env } from './types';
export { MailboxHub };

const connectorPath = (pathname: string) => pathname === '/mcp' || pathname.startsWith('/mcp/') || pathname === '/authorize'
  || pathname === '/oauth/token' || pathname === '/oauth/register' || pathname.startsWith('/.well-known/oauth-');

export default {
  async fetch(request: Request, env: Env, ctx: ExecutionContext): Promise<Response> {
    if (env.OAUTH_KV && connectorPath(new URL(request.url).pathname)) {
      const { connectorFetch } = await import('./mcp');
      return connectorFetch(request, env, ctx);
    }
    return app.fetch(request, env, ctx);
  }
} satisfies ExportedHandler<Env>;
