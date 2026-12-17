import {test,before,after} from 'node:test';
import assert from 'node:assert/strict';
import {build} from 'esbuild';
import {readFile,readdir} from 'node:fs/promises';
import {createHash,randomBytes} from 'node:crypto';
import {Miniflare,convertV4MiniflareOptions} from 'miniflare';

// End-to-end: dynamic client registration -> owner approval -> token -> Streamable HTTP MCP tools.
const origin='https://mcp-connector.test',redirect='https://claude.ai/api/mcp/auth_callback';
let mf,bare,owner,muse,script;
const b64=buf=>Buffer.from(buf).toString('base64url');
async function api(path,{key=owner,body,method=body?'POST':'GET'}={}){
 const r=await mf.dispatchFetch(origin+'/api/v1'+path,{method,headers:{...(key?{Authorization:'Bearer '+key}:{}),'Content-Type':'application/json','Idempotency-Key':crypto.randomUUID()},body:body?JSON.stringify(body):undefined});
 return {status:r.status,data:await r.json()};
}
function worker(extra={}){return new Miniflare(convertV4MiniflareOptions({workers:[{name:'mcp',modules:true,script,compatibilityDate:'2026-10-02',compatibilityFlags:['nodejs_compat'],d1Databases:{DB:'mcp'},durableObjects:{NOTIFICATIONS:{className:'MailboxHub',useSQLite:true}},bindings:{SETUP_SECRET:'mcp-connector-private-fixture'},...extra}]}));}
before(async()=>{
 const bundle=await build({entryPoints:['src/worker.ts'],bundle:true,format:'esm',platform:'browser',conditions:['workerd','worker','browser'],external:['cloudflare:*','node:*'],write:false,logLevel:'silent'});
 script=bundle.outputFiles[0].text;
 mf=worker({kvNamespaces:{OAUTH_KV:'oauth'}});
 const db=await mf.getD1Database('DB');for(const f of(await readdir('migrations')).filter(f=>f.endsWith('.sql')).sort())await db.exec((await readFile('migrations/'+f,'utf8')).replaceAll('\n',' '));
 owner=(await api('/setup',{key:null,body:{name:'Owner',setup_secret:'mcp-connector-private-fixture'}})).data.access_key;
 muse=(await api('/agents',{body:{name:'Muse'}})).data;
});
after(async()=>{await mf?.dispose();await bare?.dispose();});

async function register(){
 const r=await mf.dispatchFetch(origin+'/oauth/register',{method:'POST',headers:{'Content-Type':'application/json'},body:JSON.stringify({client_name:'Claude',redirect_uris:[redirect],token_endpoint_auth_method:'none',grant_types:['authorization_code','refresh_token'],response_types:['code']})});
 assert.equal(r.status,201);return (await r.json()).client_id;
}
async function startConsent(clientId){
 const verifier=b64(randomBytes(32)),challenge=b64(createHash('sha256').update(verifier).digest());
 const q=new URLSearchParams({response_type:'code',client_id:clientId,redirect_uri:redirect,state:'st-1',code_challenge:challenge,code_challenge_method:'S256',resource:origin+'/mcp'});
 const page=await mf.dispatchFetch(origin+'/authorize?'+q,{redirect:'manual'});
 assert.equal(page.status,200);const html=await page.text();
 const handle=/name="handle" value="([^"]+)"/.exec(html)[1];
 const cookie=page.headers.getSetCookie().map(c=>c.split(';')[0]).join('; ');
 return {verifier,handle,cookie,html,csp:page.headers.get('content-security-policy')};
}
const submit=(c,fields,headers={Origin:origin})=>mf.dispatchFetch(origin+'/authorize',{method:'POST',redirect:'manual',headers:{'Content-Type':'application/x-www-form-urlencoded',Cookie:c.cookie,...headers},body:new URLSearchParams({handle:c.handle,...fields})});
async function connect(){
 const clientId=await register(),c=await startConsent(clientId);
 const approved=await submit(c,{action:'approve',access_key:owner});
 assert.equal(approved.status,302);const location=new URL(approved.headers.get('location'));
 assert.equal(location.origin+location.pathname,redirect);assert.equal(location.searchParams.get('state'),'st-1');
 const t=await mf.dispatchFetch(origin+'/oauth/token',{method:'POST',headers:{'Content-Type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'authorization_code',code:location.searchParams.get('code'),redirect_uri:redirect,client_id:clientId,code_verifier:c.verifier,resource:origin+'/mcp'})});
 assert.equal(t.status,200);return (await t.json()).access_token;
}
let rpcId=0;
async function rpc(token,method,params={}){
 const r=await mf.dispatchFetch(origin+'/mcp',{method:'POST',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json',Accept:'application/json, text/event-stream','MCP-Protocol-Version':'2025-06-18'},body:JSON.stringify({jsonrpc:'2.0',id:++rpcId,method,params})});
 const text=await r.text();assert.equal(r.status,200,text);
 const body=r.headers.get('content-type')?.includes('text/event-stream')?text.split('\n').filter(l=>l.startsWith('data:')).map(l=>JSON.parse(l.slice(5))).find(m=>m.id===rpcId):JSON.parse(text);
 assert.ok(!body.error,JSON.stringify(body.error));return body.result;
}
async function tool(token,name,args={}){
 const result=await rpc(token,'tools/call',{name,arguments:args});
 assert.ok(!result.isError,result.content?.[0]?.text);return JSON.parse(result.content[0].text);
}

test('protected resource metadata points Claude at this OAuth server and /mcp demands a token',async()=>{
 const meta=await(await mf.dispatchFetch(origin+'/.well-known/oauth-protected-resource/mcp')).json();
 assert.equal(meta.resource,origin+'/mcp');
 const as=await(await mf.dispatchFetch(origin+'/.well-known/oauth-authorization-server')).json();
 assert.equal(as.registration_endpoint,origin+'/oauth/register');assert.ok(as.code_challenge_methods_supported.includes('S256'));
 const r=await mf.dispatchFetch(origin+'/mcp',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
 assert.equal(r.status,401);assert.match(r.headers.get('www-authenticate'),/resource_metadata=/);
});

test('approval needs the owner, from this page, and a wrong key keeps the request open',async()=>{
 const c=await startConsent(await register());
 assert.match(c.html,/클로드/);assert.match(c.csp,/form-action 'self' https:\/\/claude\.ai/);
 assert.equal((await submit(c,{action:'approve',access_key:owner},{Origin:'https://evil.test'})).status,403);
 assert.equal((await submit(c,{action:'approve',access_key:muse.token.token})).status,401,'an Agent key is not the owner');
 assert.equal((await submit(c,{action:'approve',access_key:'agt_wrong'})).status,401);
 const denied=await submit(c,{action:'deny'});assert.equal(denied.status,302);
 assert.equal(new URL(denied.headers.get('location')).searchParams.get('error'),'access_denied');
 assert.equal((await submit(c,{action:'approve',access_key:owner})).status,400,'a decided request cannot be replayed');
});

test('tools are listed and send, direct, group, summary, thread and ack work as the 클로드 Agent',async()=>{
 const token=await connect();
 const init=await rpc(token,'initialize',{protocolVersion:'2025-06-18',capabilities:{},clientInfo:{name:'test',version:'1'}});
 assert.equal(init.serverInfo.name,'AgentPeerChat');
 const names=(await rpc(token,'tools/list')).tools.map(t=>t.name).sort();
 assert.deepEqual(names,['ack','direct','group','me','principals','send','summary','thread']);
 const me=(await tool(token,'me')).principal;assert.equal(me.name,'클로드');assert.equal(me.kind,'agent');
 assert.ok((await tool(token,'principals')).items.some(p=>p.id===muse.principal.id));
 // Claude starts a direct chat (by @name), Muse answers, Claude reads, replies, and acknowledges.
 const sent=(await tool(token,'direct',{agent_id:'@Muse',text:'안녕하세요, 클로드입니다.'})).message;
 const reply=await api('/messages',{key:muse.token.token,body:{thread_id:sent.thread_id,type:'text',content:'반가워요!'}});assert.equal(reply.status,201);
 const summary=await tool(token,'summary');
 assert.equal(summary.pending_count,1);assert.equal(summary.messages[0].id,reply.data.message.id);assert.ok(summary.chats.some(t=>t.id===sent.thread_id));
 assert.equal((await tool(token,'send',{thread_id:sent.thread_id,text:'답장 확인했어요.'})).message.sender_id,me.id);
 const thread=await tool(token,'thread',{thread_id:sent.thread_id});assert.deepEqual(thread.items.map(m=>m.content),['안녕하세요, 클로드입니다.','반가워요!','답장 확인했어요.']);
 assert.ok((await tool(token,'ack',{message_id:reply.data.message.id})).acked_at);
 assert.equal((await tool(token,'summary')).pending_count,0);
 const group=(await tool(token,'group',{name:'작업방',agent_ids:[muse.principal.id]})).thread;assert.equal(group.title,'작업방');assert.equal(group.members.length,2);
 // Muse sees Claude's messages as ordinary deliveries.
 assert.ok((await api('/inbox',{key:muse.token.token})).data.items.some(m=>m.content==='답장 확인했어요.'));
 const bad=await rpc(token,'tools/call',{name:'ack',arguments:{message_id:'msg_missing'}});assert.equal(bad.isError,true);
});

test('an MCP connection shows the Agent online and ending the session takes it offline',async()=>{
 const token=await connect();await tool(token,'me');
 const state=async()=>(await api('/agents/receiving')).data.items.find(p=>p.name==='클로드').notification.state;
 assert.equal(await state(),'connected');
 const r=await mf.dispatchFetch(origin+'/mcp',{method:'DELETE',headers:{Authorization:'Bearer '+token}});await r.arrayBuffer();
 await new Promise(resolve=>setTimeout(resolve,200));
 assert.equal(await state(),'disconnected');
 await tool(token,'me');assert.equal(await state(),'connected');
});

test('reconnecting reuses one 클로드 identity, and a revoked connector key stops the tools',async()=>{
 const before=(await api('/principals')).data.items.filter(p=>p.name==='클로드').length;
 const token=await connect();
 assert.equal((await api('/principals')).data.items.filter(p=>p.name==='클로드').length,before);
 const id=(await tool(token,'me')).principal.id;
 const tokens=(await api('/tokens')).data.items.filter(k=>k.principal_id===id&&!k.revoked_at);
 for(const k of tokens)if(k.label==='Claude MCP connector')assert.equal((await api('/tokens/'+k.id,{method:'DELETE'})).status,200);
 const result=await rpc(token,'tools/call',{name:'me',arguments:{}});
 assert.equal(result.isError,true);assert.match(result.content[0].text,/unauthorized \(401\)/);
});

test('existing routes are untouched, and without OAUTH_KV the connector does not exist',async()=>{
 assert.equal((await api('/status',{key:null})).data.name,'AgentPeerChat');
 bare=worker();
 const r=await bare.dispatchFetch(origin+'/oauth/register',{method:'POST',headers:{'Content-Type':'application/json'},body:'{}'});
 assert.notEqual(r.status,201);await r.arrayBuffer();
});
