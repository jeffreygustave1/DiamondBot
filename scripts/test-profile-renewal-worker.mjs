import assert from 'node:assert/strict';
import {randomBytes,createHash} from 'node:crypto';
import {mkdtemp,readFile,writeFile,readdir,rm,symlink,mkdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
const root=resolve(new URL('..',import.meta.url).pathname),dir=await mkdtemp(join(tmpdir(),'diamond-profile-renewal-'));
const origin='https://diamondbot.pages.dev',site='https://diamondsite.pages.dev',client='AgB4VQm1xL3k9C0fN6wR2vP7dY5sH8zU',callback=site+'/api/profile-photo/callback?diamond_auth_callback=1',scope='openid profile profile_photo:write offline_access';
const RealDate=Date;let offset=0;let sqlite;
function wrap(native){const stmt=(sql,values=[])=>{const s=native.prepare(sql);return {bind(...a){return stmt(sql,a)},first(){return s.get(...values)??null},all(){return {results:s.all(...values)}},run(){return {meta:{changes:Number(s.run(...values).changes)}}}};};return {native,prepare:stmt,batch(stmts){native.exec('BEGIN IMMEDIATE');try{const r=stmts.map(s=>s.run());native.exec('COMMIT');return r}catch(e){native.exec('ROLLBACK');throw e}}};}
const hash=v=>createHash('sha256').update(v).digest('base64url');
try{
 await symlink(join(root,'node_modules'),join(dir,'node_modules'),'dir');await mkdir(join(dir,'src'));
 for(const file of await readdir(join(root,'worker/src')))await writeFile(join(dir,'src',file),await readFile(join(root,'worker/src',file)));
 const entry=join(dir,'src/index.ts');await writeFile(entry,(await readFile(entry,'utf8')).replace('database: env.DB,','database: env.DB.native,'));
 const bundle=join(dir,'worker.mjs');execFileSync(join(root,'node_modules/.bin/esbuild'),[entry,'--bundle','--platform=node','--format=esm','--packages=external','--outfile='+bundle],{stdio:'ignore'});
 const {default:worker}=await import(bundle);sqlite=new DatabaseSync(join(dir,'identity.sqlite'));sqlite.exec('PRAGMA foreign_keys=ON');
 for(const f of (await readdir(join(root,'worker/migrations'))).filter(x=>x.endsWith('.sql')).sort())sqlite.exec(await readFile(join(root,'worker/migrations',f),'utf8'));
 sqlite.prepare('UPDATE oauthClient SET disabled=0 WHERE clientId=?').run(client);
 const env={DB:wrap(sqlite),APP_ORIGIN:origin,BETTER_AUTH_SECRET:randomBytes(48).toString('hex'),DIAMOND_SITE_PROFILE_SCOPE_ENABLED:'1',DIAMOND_SITE_PROFILE_RENEWAL_ENABLED:'1'};
 const call=(path,options={})=>worker.fetch(new Request(origin+path,options),env);
 const password=randomBytes(24).toString('hex'),signup=await call('/api/auth/sign-up/email',{method:'POST',headers:{origin,'content-type':'application/json'},body:JSON.stringify({name:'Fixture Owner',username:'fixture-renew',email:'fixture-renew@example.invalid',password})});
 assert.equal(signup.status,200);const user=(await signup.json()).user,cookie=signup.headers.getSetCookie().map(v=>v.split(';')[0]).join('; ');
 sqlite.prepare('UPDATE user SET emailVerified=1 WHERE id=?').run(user.id);
 async function device(){const r=await call('/api/auth/sign-in/email',{method:'POST',headers:{origin,'content-type':'application/json'},body:JSON.stringify({email:'fixture-renew@example.invalid',password})});assert.equal(r.status,200);return r.headers.getSetCookie().map(v=>v.split(';')[0]).join('; ');}
 async function grant(c,sc=scope){
  const verifier=randomBytes(32).toString('base64url'),state=randomBytes(24).toString('base64url'),nonce=randomBytes(24).toString('base64url');
  const params=new URLSearchParams({response_type:'code',client_id:client,redirect_uri:callback,scope:sc,state,nonce,code_challenge:hash(verifier),code_challenge_method:'S256'});
  const r=await call('/api/auth/oauth2/authorize?'+params,{headers:{origin,cookie:c,accept:'application/json'}});let dest=new URL(r.headers.get('location')||(await r.json()).url,origin);
  if(dest.pathname==='/consent'){const keys=new Set(['sig','ba_param',...dest.searchParams.getAll('ba_param')]),query=new URLSearchParams([...dest.searchParams].filter(([key])=>keys.has(key))).toString();const decision=await call('/api/auth/oauth2/consent',{method:'POST',headers:{origin,cookie:c,'content-type':'application/json'},body:JSON.stringify({accept:true,oauth_query:query})});assert.equal(decision.status,200);dest=new URL((await decision.json()).url);}
  assert.equal(dest.searchParams.get('state'),state);const r2=await call('/api/auth/oauth2/token',{method:'POST',headers:{'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'authorization_code',client_id:client,redirect_uri:callback,code:dest.searchParams.get('code'),code_verifier:verifier})});assert.equal(r2.status,200);return r2.json();
 }
 const refresh=(token)=>call('/api/auth/oauth2/token',{method:'POST',headers:{origin:site,'content-type':'application/x-www-form-urlencoded'},body:new URLSearchParams({grant_type:'refresh_token',client_id:client,refresh_token:token,scope})});
 const proof=token=>call('/api/identity/scoped-profile-account',{headers:{origin:site,authorization:'Bearer '+token}});
 const revoked=token=>call('/api/identity/scoped-profile-revoke',{method:'POST',headers:{origin:site,authorization:'Bearer '+token,'x-diamond-token-kind':'refresh'}});
 const row=t=>sqlite.prepare('SELECT * FROM oauthRefreshToken WHERE token=?').get(hash(t));
 // An original read-only photo grant never receives a refresh token.
 const legacy=await grant(cookie,'openid profile profile_photo:write');assert.equal(legacy.refresh_token,undefined);
 const a=await grant(cookie),bCookie=await device(),b=await grant(bCookie),c=await grant(await device());
 assert.match(a.refresh_token,/^[A-Za-z]{32}$/);const aRow=row(a.refresh_token),bRow=row(b.refresh_token),cRow=row(c.refresh_token);
 assert.ok(aRow.sessionId&&aRow.authorizationCodeId);assert.notEqual(aRow.authorizationCodeId,bRow.authorizationCodeId);assert.notEqual(aRow.sessionId,bRow.sessionId);
 const identified=await proof(a.access_token);assert.equal(identified.status,200);const state=await identified.json();assert.equal(state.sub,user.id);assert.equal(state.renewable,true);assert.ok(state.absoluteExpiresAt<=Date.now()+7*86400000);
 // Clock advanced beyond the real ten-minute token, no new login.
 globalThis.Date=class extends RealDate{constructor(...args){super(...(args.length?args:[RealDate.now()+offset]));}static now(){return RealDate.now()+offset;}};
 offset=610000;
 assert.equal((await proof(a.access_token)).status,401);
 const alternate=await call('/api/auth/oauth2/token',{method:'POST',headers:{'content-type':'application/json'},body:JSON.stringify({grant_type:'refresh_token',client_id:client,refresh_token:a.refresh_token,scope})});assert.equal(alternate.status,400);
 const first=await refresh(a.refresh_token);assert.equal(first.status,200);const a2=await first.json();assert.notEqual(a2.refresh_token,a.refresh_token);assert.ok(row(a.refresh_token).revoked);assert.equal(row(a2.refresh_token).sessionId,aRow.sessionId);assert.equal((await proof(a2.access_token)).status,200);
 const sibling=await refresh(b.refresh_token);assert.equal(sibling.status,200);const b2=await sibling.json();assert.equal((await proof(b2.access_token)).status,200);
 // Replay revokes only its own code family, not another trusted device.
 assert.equal((await refresh(a.refresh_token)).status,400);assert.equal((await proof(a2.access_token)).status,401);assert.equal((await proof(b2.access_token)).status,200);
 // Device locked during valid issuer session: no refresh or private proof.
 sqlite.prepare('INSERT INTO identity_locked_session VALUES(?,?,?,?,?,?)').run(bRow.sessionId,user.id,'fixture-sealed','fixture-digest','fixture-placeholder',Date.now());
 assert.equal((await refresh(b2.refresh_token)).status,400);assert.equal((await proof(b2.access_token)).status,401);
 // Explicit Site logout revokes only its exact family. The original account
 // session remains present and unrelated OAuth sessions survive.
 const c2=await refresh(c.refresh_token);assert.equal(c2.status,200);const cTokens=await c2.json();assert.equal((await revoked(cTokens.refresh_token)).status,200);assert.equal((await refresh(cTokens.refresh_token)).status,400);assert.equal((await proof(cTokens.access_token)).status,401);assert.ok(sqlite.prepare('SELECT id FROM session WHERE id=?').get(cRow.sessionId));
 // Original issuer session removal (default offline scope would survive).
 const d=await grant(await device()),dRow=row(d.refresh_token);sqlite.prepare('DELETE FROM session WHERE id=?').run(dRow.sessionId);
 assert.equal((await refresh(d.refresh_token)).status,400);assert.ok(row(d.refresh_token).revoked);assert.equal((await proof(d.access_token)).status,401);
 const idle=await grant(await device()),idleRow=row(idle.refresh_token);sqlite.prepare('UPDATE oauthRefreshToken SET createdAt=? WHERE id=?').run(new Date(Date.now()-72*3600000-1000).toISOString(),idleRow.id);assert.equal((await refresh(idle.refresh_token)).status,400);
 const e=await grant(await device()),eRow=row(e.refresh_token);sqlite.prepare('UPDATE session SET expiresAt=? WHERE id=?').run(new Date(Date.now()+14*86400000).toISOString(),eRow.sessionId);offset+=7*86400000+1000;assert.equal((await refresh(e.refresh_token)).status,400);
 console.log('PASS actual dedicated 4-scope refresh, >600s clock advancement+rotation, per-family replay revoke, other device unaffected, locked/removed issuer session deny, logout own family, 7d absolute/72h idle caps, old grant no refresh');
}finally{globalThis.Date=RealDate;sqlite?.close();await rm(dir,{recursive:true,force:true});}
