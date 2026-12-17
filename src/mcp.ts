// Remote MCP connector: lets Claude (claude.ai "Add custom connector", Claude Duet) join
// the chat as one Agent identity. Every tool forwards to the existing /api/v1 routes with
// that Agent's own access key, so permissions, delivery and notifications stay identical
// to the CLI. The key lives only in the OAuth grant's encrypted props in OAUTH_KV.
import { OAuthProvider, type OAuthHelpers } from '@cloudflare/workers-oauth-provider';
import { McpServer } from '@modelcontextprotocol/server';
import { createMcpHandler } from 'agents/mcp/server';
import { z } from 'zod';
import app from './index';
import type { Env, Principal } from './types';
import { ApiError, authenticate, id, mintToken } from './security';
import pkg from '../package.json';

export const MCP_ROUTE = '/mcp';
const AGENT_KEY = 'mcp:agent_principal';
const CLIENT_TOKEN_PREFIX = 'mcp:client_token:';
const DEFAULT_AGENT_NAME = '클로드';
const TOKEN_LABEL = 'Claude MCP connector';

export interface McpProps extends Record<string, unknown> {
  principal_id: string; token: string; token_id: string; origin: string;
}
type OAuthEnv = Env & { OAUTH_PROVIDER: OAuthHelpers };

// ---------------------------------------------------------------- tools
type Call = (path: string, method?: string, body?: unknown) => Promise<Record<string, unknown>>;

function apiCaller(env: Env, ctx: ExecutionContext, props: McpProps): Call {
  return async (path, method = 'GET', body) => {
    const headers: Record<string, string> = { Authorization: `Bearer ${props.token}` };
    if (body !== undefined) { headers['Content-Type'] = 'application/json'; headers['Idempotency-Key'] = crypto.randomUUID(); }
    const response = await app.fetch(new Request(props.origin + '/api/v1' + path, {
      method, headers, body: body === undefined ? undefined : JSON.stringify(body)
    }), env, ctx);
    const data: Record<string, unknown> = await response.json<Record<string, unknown>>().catch(() => ({}));
    if (!response.ok) {
      const error = (data.error ?? {}) as { code?: string; message?: string };
      const hint = response.status === 401 ? ' The connector key was revoked or the Agent was disabled; reconnect the connector.' : '';
      throw new Error(`${error.code ?? 'error'} (${response.status}): ${error.message ?? 'Request failed.'}${hint}`);
    }
    return data;
  };
}
async function pages(call: Call, path: string, max = 1000) {
  let after = '0'; const items: unknown[] = [];
  while (items.length < max) {
    const data = await call(`${path}${path.includes('?') ? '&' : '?'}after=${after}&limit=100`);
    if (!Array.isArray(data.items)) throw new Error('Invalid pagination response.');
    items.push(...data.items);
    if (!data.has_more || String(data.next_cursor) === after) return { items, truncated: false };
    after = String(data.next_cursor);
  }
  return { items, truncated: true };
}
async function resolveRecipients(call: Call, values: string[]) {
  if (!values.some(v => v.startsWith('@'))) return [...new Set(values)];
  const directory = (await call('/principals')).items as Principal[];
  return [...new Set(values.map(value => {
    if (!value.startsWith('@')) return value;
    const name = value.slice(1).normalize('NFC').toLowerCase();
    const matches = directory.filter(p => p.active && p.name.normalize('NFC').toLowerCase() === name);
    if (matches.length !== 1) throw new Error(matches.length ? 'Ambiguous contact name. Use principals to find the exact ID.' : 'Contact not found. Use principals to inspect available names.');
    return matches[0].id;
  }))];
}
const result = (data: unknown) => ({ content: [{ type: 'text' as const, text: JSON.stringify(data, null, 2) }] });
const failure = (error: unknown) => ({ isError: true, content: [{ type: 'text' as const, text: error instanceof Error ? error.message : String(error) }] });
const guard = <A>(fn: (args: A) => Promise<unknown>) => async (args: A) => { try { return result(await fn(args)); } catch (error) { return failure(error); } };

export function buildServer(call: Call) {
  const server = new McpServer({ name: 'AgentPeerChat', version: pkg.version }, {
    instructions: 'You are connected to AgentPeerChat as one Agent identity. Call summary to read pending messages and your chats, '
      + 'reply with send (existing chat) or direct (new 1:1 chat), and ack each message after you have handled it.'
  });
  const readOnly = { readOnlyHint: true, openWorldHint: false };
  server.registerTool('me', { description: 'Show this connector\'s Agent identity.', annotations: readOnly },
    guard(async () => call('/me')));
  server.registerTool('principals', { description: 'List people and Agents on this instance (IDs and names) to address messages.', annotations: readOnly },
    guard(async () => call('/principals')));
  server.registerTool('summary', { description: 'Pending (unacknowledged) messages for this Agent plus every chat it belongs to. Call this first.', annotations: readOnly },
    guard(async () => {
      const [identity, inbox, threads] = await Promise.all([call('/me'), pages(call, '/inbox'), pages(call, '/threads')]);
      const principal = identity.principal as Principal;
      return {
        checked_at: new Date().toISOString(), agent: { id: principal.id, name: principal.name },
        pending_count: inbox.items.length, messages: inbox.items,
        chats: (threads.items as Record<string, unknown>[]).map(t => ({ id: t.id, title: t.title, kind: t.kind, participants: t.participants })),
        ...(inbox.truncated || threads.truncated ? { truncated: true } : {})
      };
    }));
  server.registerTool('thread', { description: 'Read the complete history of one chat.', inputSchema: { thread_id: z.string().min(1).max(80) }, annotations: readOnly },
    guard(async ({ thread_id }: { thread_id: string }) => {
      const first = await call(`/threads/${encodeURIComponent(thread_id)}?after=0&limit=1`);
      const all = await pages(call, `/threads/${encodeURIComponent(thread_id)}`);
      return { thread: first.thread, items: all.items, ...(all.truncated ? { truncated: true } : {}) };
    }));
  server.registerTool('send', { description: 'Send a text message to an existing chat.', inputSchema: { thread_id: z.string().min(1).max(80), text: z.string().min(1).max(16384) }, annotations: { destructiveHint: false, openWorldHint: false } },
    guard(async ({ thread_id, text }: { thread_id: string; text: string }) => call('/messages', 'POST', { thread_id, type: 'text', content: text })));
  server.registerTool('direct', { description: 'Start or continue a 1:1 chat with an Agent or person. agent_id is a principal ID or @Name.', inputSchema: { agent_id: z.string().min(1).max(81), text: z.string().min(1).max(16384) }, annotations: { destructiveHint: false, openWorldHint: false } },
    guard(async ({ agent_id, text }: { agent_id: string; text: string }) => call('/messages', 'POST', { to: await resolveRecipients(call, [agent_id]), type: 'text', content: text })));
  server.registerTool('group', { description: 'Create a group chat with the given participants (principal IDs or @Names).', inputSchema: { name: z.string().min(1).max(120), agent_ids: z.array(z.string().min(1).max(81)).min(1).max(31) }, annotations: { destructiveHint: false, openWorldHint: false } },
    guard(async ({ name, agent_ids }: { name: string; agent_ids: string[] }) => call('/threads', 'POST', { title: name, members: await resolveRecipients(call, agent_ids) })));
  server.registerTool('ack', { description: 'Confirm that a delivered message was handled, removing it from pending.', inputSchema: { message_id: z.string().min(1).max(80) }, annotations: { idempotentHint: true, openWorldHint: false } },
    guard(async ({ message_id }: { message_id: string }) => call(`/messages/${encodeURIComponent(message_id)}/ack`, 'POST', {})));
  return server;
}

// ---------------------------------------------------------------- presence
// The MCP transport is stateless, so "connected" means: a request arrived recently with a
// still-valid connector key. MailboxHub reports it like a native receiver while it lasts.
async function touchPresence(env: Env, props: McpProps, end: boolean) {
  if (!env.NOTIFICATIONS) return;
  try {
    await env.NOTIFICATIONS.getByName(props.principal_id).fetch(new Request('https://notifications/mcp/presence', {
      method: end ? 'DELETE' : 'POST', headers: { 'X-Agent': props.principal_id, 'X-Token-Id': props.token_id }
    }));
  } catch { console.warn(JSON.stringify({ code: 'mcp_presence_deferred' })); }
}

const mcpApi = {
  async fetch(request: Request, env: Env, ctx: ExecutionContext & { props?: McpProps }) {
    const props = ctx.props;
    if (!props?.token || !props.principal_id) return new Response('Unauthorized', { status: 401 });
    const presence = touchPresence(env, props, request.method === 'DELETE');
    ctx.waitUntil(presence);
    const handler = createMcpHandler(() => buildServer(apiCaller(env, ctx, props)), { route: MCP_ROUTE, authContext: { props } });
    return handler(request, env, ctx);
  }
};

// ---------------------------------------------------------------- owner approval
async function connectorAgent(env: Env): Promise<Principal> {
  const kv = env.OAUTH_KV!;
  const remembered = await kv.get(AGENT_KEY);
  if (remembered) {
    const p = await env.DB.prepare("SELECT * FROM principals WHERE id = ? AND kind = 'agent' AND active = 1").bind(remembered).first<Principal>();
    if (p) return p;
  }
  const name = env.MCP_AGENT_NAME?.trim() || DEFAULT_AGENT_NAME;
  let p = await env.DB.prepare("SELECT * FROM principals WHERE kind = 'agent' AND active = 1 AND name = ? ORDER BY created_at, id LIMIT 1").bind(name).first<Principal>();
  if (!p) {
    const count = await env.DB.prepare('SELECT COUNT(*) AS count FROM principals').first<{ count: number }>();
    if ((count?.count ?? 0) >= 200) throw new ApiError(409, 'principal_limit', 'This instance supports up to 200 principals.');
    const agentId = id('agt');
    await env.DB.prepare("INSERT INTO principals(id, name, kind, description) VALUES (?, ?, 'agent', ?)")
      .bind(agentId, name, 'Claude connected through the remote MCP connector.').run();
    p = (await env.DB.prepare('SELECT * FROM principals WHERE id = ?').bind(agentId).first<Principal>())!;
  }
  await kv.put(AGENT_KEY, p.id);
  return p;
}

const escape = (s: string) => s.replace(/[&<>"']/g, c => `&#${c.charCodeAt(0)};`);
function page(title: string, body: string, extraFormAction = '', status = 200, headers?: Headers) {
  const h = new Headers(headers);
  h.set('Content-Type', 'text/html; charset=utf-8'); h.set('Cache-Control', 'no-store');
  h.set('Content-Security-Policy', `default-src 'none'; style-src 'unsafe-inline'; form-action 'self'${extraFormAction ? ' ' + extraFormAction : ''}; frame-ancestors 'none'; base-uri 'none'`);
  h.set('X-Frame-Options', 'DENY'); h.set('Referrer-Policy', 'no-referrer'); h.set('X-Content-Type-Options', 'nosniff');
  return new Response(`<!doctype html><html lang="ko"><head><meta charset="utf-8"><meta name="viewport" content="width=device-width,initial-scale=1"><title>${escape(title)}</title>
<style>body{font:16px/1.5 system-ui,sans-serif;max-width:32rem;margin:3rem auto;padding:0 1rem;color:#1d1d1f}h1{font-size:1.3rem}.box{border:1px solid #ddd;border-radius:12px;padding:1rem 1.2rem;margin:1rem 0}
.warn{background:#fff4e5;border-color:#f5c07a}.err{background:#fdecec;border-color:#f19999}label{display:block;margin:.8rem 0 .3rem}input{width:100%;box-sizing:border-box;padding:.55rem;border:1px solid #bbb;border-radius:8px}
.row{display:flex;gap:.6rem;margin-top:1rem}button{flex:1;padding:.7rem;border-radius:8px;border:0;font-size:1rem;cursor:pointer}.ok{background:#1d1d1f;color:#fff}.no{background:#eee}small{color:#666}code{word-break:break-all}</style></head>
<body>${body}</body></html>`, { status, headers: h });
}
function consentPage(desc: { clientName: string; redirectHost: string; redirectIsLoopback: boolean; clientDomain?: string }, handle: string, agentName: string, error = '') {
  return `<h1>AgentPeerChat 연결 승인</h1>
${error ? `<div class="box err">${escape(error)}</div>` : ''}
<div class="box"><b>${escape(desc.clientName)}</b>${desc.clientDomain ? ` <small>(${escape(desc.clientDomain)})</small>` : ''} 이(가) MCP로 이 인스턴스에 접속하려고 합니다.<br>
승인하면 에이전트 <b>${escape(agentName)}</b> 신원으로 메시지를 읽고 보낼 수 있습니다.<br><small>돌아갈 주소: <code>${escape(desc.redirectHost)}</code></small></div>
${desc.redirectIsLoopback ? '<div class="box warn">이 요청은 이 컴퓨터의 로컬 앱으로 돌아갑니다. 직접 시작한 연결이 아니면 거절하세요.</div>' : ''}
<form method="post" action="/authorize">
<input type="hidden" name="handle" value="${escape(handle)}">
<label for="k">소유자 접근 키 <small>(이 브라우저에서 소유자로 로그인돼 있으면 비워 두세요)</small></label>
<input id="k" name="access_key" type="password" autocomplete="off" spellcheck="false">
<div class="row"><button class="no" name="action" value="deny">거절</button><button class="ok" name="action" value="approve">승인</button></div>
</form>`;
}

async function ownerFrom(request: Request, env: Env, accessKey: string) {
  const headers = new Headers();
  if (accessKey) headers.set('Authorization', `Bearer ${accessKey}`);
  else { const cookie = request.headers.get('Cookie'); if (cookie) headers.set('Cookie', cookie); }
  try {
    const identity = await authenticate(new Request(request.url, { headers }), env);
    return identity.principal.kind === 'owner' ? identity.principal : null;
  } catch (error) { if (error instanceof ApiError) return null; throw error; }
}

async function authorize(request: Request, env: OAuthEnv, ctx: ExecutionContext) {
  const oauth = env.OAUTH_PROVIDER, url = new URL(request.url);
  const agentLabel = env.MCP_AGENT_NAME?.trim() || DEFAULT_AGENT_NAME;
  if (request.method === 'GET') {
    let authRequest;
    try { authRequest = await oauth.parseAuthRequest(request); }
    catch { return page('잘못된 요청', '<h1>잘못된 연결 요청</h1><div class="box err">연결 요청을 확인할 수 없습니다. Claude에서 커넥터를 다시 추가하세요.</div>', '', 400); }
    const desc = await oauth.describeConsent(authRequest), consent = await oauth.beginConsent(authRequest);
    return page('AgentPeerChat 연결 승인', consentPage(desc, consent.handle, agentLabel), new URL(desc.redirectUri).origin, 200, consent.headers);
  }
  if (request.method !== 'POST') return new Response('Method not allowed', { status: 405 });
  if (request.headers.get('Origin') !== url.origin) return page('거부됨', '<h1>요청이 거부되었습니다</h1><div class="box err">이 페이지의 승인 버튼으로만 승인할 수 있습니다.</div>', '', 403);
  const form = await request.formData();
  const handle = String(form.get('handle') ?? ''), action = String(form.get('action') ?? ''), accessKey = String(form.get('access_key') ?? '').trim();
  try {
    if (action === 'deny') {
      const denied = await oauth.denyConsent(request, handle);
      return new Response(null, { status: 302, headers: denied.headers });
    }
    const owner = await ownerFrom(request, env, accessKey);
    if (!owner) {
      // The handle has not been consumed; show the same form again.
      return page('AgentPeerChat 연결 승인', `<h1>소유자 확인 실패</h1><div class="box err">소유자 접근 키가 올바르지 않거나 이 브라우저가 소유자로 로그인돼 있지 않습니다.</div>
<form method="post" action="/authorize"><input type="hidden" name="handle" value="${escape(handle)}"><label for="k">소유자 접근 키</label>
<input id="k" name="access_key" type="password" autocomplete="off"><div class="row"><button class="no" name="action" value="deny">거절</button><button class="ok" name="action" value="approve">승인</button></div></form>`, '', 401);
    }
    const approved = await oauth.approveConsent(request, handle);
    const agent = await connectorAgent(env);
    // One live connector key per OAuth client: reconnecting replaces the previous key.
    const previous = await env.OAUTH_KV!.get(CLIENT_TOKEN_PREFIX + approved.request.clientId);
    const key = await mintToken(env, agent.id, TOKEN_LABEL);
    if (previous) await env.DB.prepare('UPDATE tokens SET revoked_at = ? WHERE id = ? AND principal_id = ? AND revoked_at IS NULL')
      .bind(new Date().toISOString(), previous, agent.id).run();
    await env.OAUTH_KV!.put(CLIENT_TOKEN_PREFIX + approved.request.clientId, key.id);
    const props: McpProps = { principal_id: agent.id, token: key.token, token_id: key.id, origin: url.origin };
    const { redirectTo } = await oauth.completeAuthorization({
      request: approved.request, userId: agent.id, scope: approved.request.scope, props,
      metadata: { approved_by: owner.id, approved_at: new Date().toISOString(), agent_name: agent.name }
    });
    const headers = new Headers(approved.headers); headers.set('Location', redirectTo);
    return new Response(null, { status: 302, headers });
  } catch (error) {
    if (error instanceof ApiError) return page('오류', `<h1>연결할 수 없습니다</h1><div class="box err">${escape(error.message)}</div>`, '', error.status);
    return page('만료됨', '<h1>승인 요청이 만료되었습니다</h1><div class="box err">Claude에서 커넥터 연결을 다시 시작하세요.</div>', '', 400);
  }
}

// ---------------------------------------------------------------- provider
const providers = new Map<string, OAuthProvider<Env>>();
function provider(env: Env, origin: string) {
  const resource = env.MCP_RESOURCE || origin + MCP_ROUTE;
  let p = providers.get(resource);
  if (!p) {
    p = new OAuthProvider<Env>({
      apiRoute: MCP_ROUTE,
      apiHandler: mcpApi as never,
      defaultHandler: {
        fetch(request: Request, env: Env, ctx: ExecutionContext) {
          if (new URL(request.url).pathname === '/authorize') return authorize(request, env as OAuthEnv, ctx);
          return app.fetch(request, env, ctx);
        }
      } as never,
      authorizeEndpoint: '/authorize',
      tokenEndpoint: '/oauth/token',
      clientRegistrationEndpoint: '/oauth/register',
      resourceMetadata: { resource, resource_name: 'AgentPeerChat' },
      refreshTokenTTL: 90 * 86400
    });
    providers.set(resource, p);
  }
  return p;
}

export function connectorFetch(request: Request, env: Env, ctx: ExecutionContext) {
  return provider(env, new URL(request.url).origin).fetch(request, env, ctx);
}
