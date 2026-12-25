import assert from 'node:assert/strict';
import {randomBytes,createHash,generateKeyPairSync,sign} from 'node:crypto';
import {mkdtemp,readFile,writeFile,readdir,rm,symlink,mkdir} from 'node:fs/promises';
import {tmpdir} from 'node:os';
import {join,resolve} from 'node:path';
import {execFileSync} from 'node:child_process';
import {DatabaseSync} from 'node:sqlite';
import {encodeCBOR} from '@levischuck/tiny-cbor';
const root=resolve(new URL('..',import.meta.url).pathname),dir=await mkdtemp(join(tmpdir(),'diamond-mail-internal-')),cloud='https://diamondcloud.pages.dev',identity='https://diamondbot.fixture.invalid',password=randomBytes(24).toString('hex');
const originalFetch=globalThis.fetch;let ids,mail;
const b64=x=>Buffer.from(x).toString('base64url'),sha=x=>createHash('sha256').update(x).digest();
const pair=generateKeyPairSync('ec',{namedCurve:'prime256v1'}),jwk=pair.publicKey.export({format:'jwk'}),cred=randomBytes(32),credId=b64(cred);
const pub=encodeCBOR(new Map([[1,2],[3,-7],[-1,1],[-2,Buffer.from(jwk.x,'base64url')],[-3,Buffer.from(jwk.y,'base64url')]]));
function register(options){const client=Buffer.from(JSON.stringify({type:'webauthn.create',challenge:options.challenge,origin:cloud,crossOrigin:false})),size=Buffer.alloc(2);size.writeUInt16BE(cred.length);const data=Buffer.concat([sha('diamondcloud.pages.dev'),Buffer.from([0x45]),Buffer.alloc(4),Buffer.alloc(16),size,cred,Buffer.from(pub)]);return {id:credId,rawId:credId,type:'public-key',response:{clientDataJSON:b64(client),attestationObject:b64(encodeCBOR(new Map([['fmt','none'],['attStmt',new Map()],['authData',data]])))},clientExtensionResults:{}};}
function assertion(options){const client=Buffer.from(JSON.stringify({type:'webauthn.get',challenge:options.challenge,origin:cloud,crossOrigin:false})),data=Buffer.concat([sha('diamondcloud.pages.dev'),Buffer.from([0x05]),Buffer.from([0,0,0,1])]);return {id:credId,rawId:credId,type:'public-key',response:{clientDataJSON:b64(client),authenticatorData:b64(data),signature:b64(sign('sha256',Buffer.concat([data,sha(client)]),pair.privateKey)),userHandle:null},clientExtensionResults:{}};}
function wrap(native,counter){
 const brand=new WeakSet();
 const stmt=(sql,values=[])=>{const w={bind(...a){return stmt(sql,a)},first(){counter.n++;return native.prepare(sql).get(...values)??null},all(){counter.n++;return {results:native.prepare(sql).all(...values)}},run(){counter.n++;return {meta:{changes:Number(native.prepare(sql).run(...values).changes)}}}};brand.add(w);return w};
 return {native,prepare:stmt,batch(stmts){assert.ok(stmts.every(s=>brand.has(s)));native.exec('BEGIN IMMEDIATE');try{const r=stmts.map(s=>s.run());native.exec('COMMIT');return r}catch(e){native.exec('ROLLBACK');throw e}}};
}
try{
 await symlink(join(root,'node_modules'),join(dir,'node_modules'),'dir');await mkdir(join(dir,'src'));
 for(const f of await readdir(join(root,'worker/src')))await writeFile(join(dir,'src',f),await readFile(join(root,'worker/src',f)));
 const entry=join(dir,'src/index.ts'),src=await readFile(entry,'utf8');
 await writeFile(entry,src.replace('database: env.DB,','database: env.DB.native,'));
 const bundle=join(dir,'worker.mjs');execFileSync(join(root,'node_modules/.bin/esbuild'),[entry,'--bundle','--platform=node','--format=esm','--packages=external','--outfile='+bundle],{stdio:'ignore'});
 const {default:worker}=await import(bundle);
 ids=new DatabaseSync(join(dir,'identity.sqlite'));mail=new DatabaseSync(join(dir,'mail.sqlite'));ids.exec('PRAGMA foreign_keys=ON');mail.exec('PRAGMA foreign_keys=ON');
 for(const f of (await readdir(join(root,'worker/migrations'))).filter(x=>x.endsWith('.sql')).sort())ids.exec(await readFile(join(root,'worker/migrations',f),'utf8'));
 for(const f of (await readdir(join(root,'worker/mail-migrations'))).filter(x=>x.endsWith('.sql')).sort())mail.exec(await readFile(join(root,'worker/mail-migrations',f),'utf8'));
 const identityCalls={n:0},mailCalls={n:0},identityDb=wrap(ids,identityCalls),mailDb=wrap(mail,mailCalls),limiter={limit:async()=>({success:true})};
 const env={DB:identityDb,MAIL_DB:mailDb,APP_ORIGIN:identity,BETTER_AUTH_SECRET:randomBytes(48).toString('hex'),DIAMOND_NATIVE_FIRST_ENABLED:'1',DIAMOND_NATIVE_ONBOARDING_ENABLED:'1',DIAMOND_NATIVE_FIRST_SECRET:randomBytes(32).toString('hex'),DIAMOND_NATIVE_FIRST_RATE_LIMITER:limiter,DIAMOND_TRUSTED_SIGNIN_ENABLED:'1',DIAMOND_TRUSTED_SIGNIN_SECRET:randomBytes(32).toString('hex'),DIAMOND_TRUSTED_SIGNIN_RATE_LIMITER:limiter,DIAMOND_EMAIL_VERIFICATION_ENABLED:'1',DIAMOND_OTP_SECRET:randomBytes(32).toString('hex'),BREVO_API_KEY:randomBytes(32).toString('hex'),BREVO_VERIFICATION_FROM:'verify@fixture.invalid',DIAMOND_INTERNAL_MAIL_ENABLED:'1',DIAMOND_MAIL_SECRET:randomBytes(32).toString('hex'),DIAMOND_MAIL_EDGE_LIMITER:limiter};
 let fakeDeliveries=0,otp=null;
 globalThis.fetch=async(input,init)=>{
  assert.equal(String(input),'https://api.brevo.com/v3/smtp/email','No external network in fixture');
  const payload=JSON.parse(init.body);assert.equal(payload.to[0].email,'bob-fixture@example.invalid');otp=/verification code is (\d{6})\./.exec(payload.textContent)[1];fakeDeliveries++;
  return Response.json({messageId:'synthetic-legacy-only'},{status:201});
 };
 const call=async(path,{cookie='',body,method=body===undefined?'GET':'POST',origin=cloud,expected=200,extra={}}={})=>{
  const r=await worker.fetch(new Request(identity+path,{method,headers:{origin,cookie,'cf-connecting-ip':'192.0.2.50',...(body===undefined?{}:{'content-type':'application/json'}),...extra},...(body===undefined?{}:{body:JSON.stringify(body)})}),env,{waitUntil(){}});
  const text=await r.text();assert.equal(r.status,expected,path+': '+text.slice(0,300));let data=JSON.parse(text);return {data,cookie:r.headers.getSetCookie().map(x=>x.split(';')[0]).join('; '),headers:r.headers};
 };
 const native='/api/identity/native-first/',prefix='/api/identity/mail/';
 const m=(path,options)=>call(prefix+path,options);
 await m('session',{expected:401});
 env.DIAMOND_INTERNAL_MAIL_ENABLED='0';await m('session',{expected:503});env.DIAMOND_INTERNAL_MAIL_ENABLED='1';
 env.MAIL_DB=identityDb;await m('session',{expected:503});env.MAIL_DB=mailDb;
 const blockedBefore=[identityCalls.n,mailCalls.n];
 env.DIAMOND_MAIL_EDGE_LIMITER={limit:async()=>({success:false})};await m('session',{expected:429});
 assert.deepEqual([identityCalls.n,mailCalls.n],blockedBefore);env.DIAMOND_MAIL_EDGE_LIMITER=limiter;
 const boot=await call(native+'start',{body:{name:'Alice fixture',username:'alice-fixture',password}});
 const reg=(await call(native+'registration-options',{cookie:boot.cookie,body:{}})).data.options;
 await call(native+'register-passkey',{cookie:boot.cookie,body:register(reg)});
 const opt=(await call(native+'assertion-options',{cookie:boot.cookie,body:{}})).data.options;
 await call(native+'verify-passkey',{cookie:boot.cookie,body:assertion(opt)});
 await call(native+'activation-code',{cookie:boot.cookie,expected:409});
 await m('session',{cookie:boot.cookie,expected:401});
 const alice=await call(native+'activate',{cookie:boot.cookie,body:{}});
 const aliceId=ids.prepare("SELECT id FROM user WHERE username='alice-fixture'").get().id;
 assert.equal(ids.prepare('SELECT emailVerified FROM user WHERE id=?').get(aliceId).emailVerified,0);
 assert.equal((await m('session',{cookie:alice.cookie})).data.transport,'diamond-internal');
 const bob=await call('/api/auth/sign-up/email',{origin:identity,body:{name:'Bob fixture',username:'bob-fixture',email:'bob-fixture@example.invalid',password}});
 const bobId=bob.data.user.id;
 await m('session',{cookie:bob.cookie,expected:403});
 await call('/api/identity/email-verification/request',{origin:identity,cookie:bob.cookie,body:{}});
 await call('/api/identity/email-verification/confirm',{origin:identity,cookie:bob.cookie,body:{code:otp}});
 assert.equal(fakeDeliveries,1);
 await m('session',{cookie:bob.cookie});
 const charlie=await call('/api/auth/sign-up/email',{origin:identity,body:{name:'Charlie fixture',username:'charlie-fixture',email:'charlie-fixture@example.invalid',password}});
 await m('mailboxes',{cookie:charlie.cookie,expected:403});
 const aliceBox=(await m('mailboxes',{cookie:alice.cookie})).data.mailboxes[0],bobBox=(await m('mailboxes',{cookie:bob.cookie})).data.mailboxes[0];
 assert.equal(aliceBox.address,'alice-fixture');assert.equal(bobBox.address,'bob-fixture');assert.notEqual(aliceBox.id,bobBox.id);
 await m('mailboxes',{cookie:alice.cookie,origin:'https://evil.invalid',expected:403});
 await m('mailboxes',{cookie:alice.cookie,extra:{'sec-fetch-site':'cross-site'},expected:403});
 const form={mailboxId:aliceBox.id,subject:'Synthetic private subject',body:'Synthetic encrypted body content',recipients:['bob-fixture@Diamond.com'],clientRequestId:'11111111-2222-4333-8444-555555555555'};
 await m('drafts',{cookie:alice.cookie,body:{...form,recipients:['someone@example.invalid']},expected:400});
 await m('drafts',{cookie:alice.cookie,body:{...form,recipients:['bob-fixture','bob-fixture']},expected:400});
 await m('drafts',{cookie:alice.cookie,body:{...form,mailboxId:bobBox.id},expected:404});
 const draft=(await m('drafts',{cookie:alice.cookie,body:form,expected:201})).data.draft;
 const retry=(await m('drafts',{cookie:alice.cookie,body:form,expected:201})).data.draft;
 assert.equal(retry.id,draft.id);
 const changed=(await m('drafts/'+draft.id,{cookie:alice.cookie,method:'PATCH',body:{mailboxId:aliceBox.id,subject:'Edited private subject',body:'Edited private body',recipients:['bob-fixture']}})).data.draft;
 assert.equal(changed.body,'Edited private body');
 const raw=JSON.stringify(mail.prepare('SELECT * FROM internal_mail_messages').all());assert.ok(!raw.includes('Edited private')&&!raw.includes('bob-fixture')&&!raw.includes('alice-fixture'));
 const bad=(await m('drafts',{cookie:alice.cookie,body:{mailboxId:aliceBox.id,subject:'Unavailable',body:'No delivery',recipients:['charlie-fixture']},expected:201})).data.draft;
 await m('messages/'+bad.id+'/send',{cookie:alice.cookie,body:{},expected:409});
 assert.equal(mail.prepare('SELECT status FROM internal_mail_messages WHERE id=?').get(bad.id).status,'draft');
 const sends=await Promise.all([m('messages/'+draft.id+'/send',{cookie:alice.cookie,body:{}}),m('messages/'+draft.id+'/send',{cookie:alice.cookie,body:{}})]);
 assert.ok(sends.every(x=>x.data.messageId===draft.id));
 const sent=(await m('messages?mailboxId='+aliceBox.id+'&folder=sent',{cookie:alice.cookie})).data.messages;
 const inbox=(await m('messages?mailboxId='+bobBox.id+'&folder=inbox',{cookie:bob.cookie})).data.messages;
 assert.equal(sent.length,1);assert.equal(inbox.length,1);const received=inbox[0].id;
 const viewed=(await m('messages/'+received+'/body',{cookie:bob.cookie})).data.message;
 assert.equal(viewed.body,'Edited private body');assert.equal(viewed.fromAddress,'alice-fixture');assert.deepEqual(viewed.recipients,[{email:'bob-fixture',type:'to'}]);
 await m('messages/'+received+'/body',{cookie:alice.cookie,expected:404});
 await m('messages/'+draft.id+'/body',{cookie:bob.cookie,expected:404});
 await m('messages?mailboxId='+bobBox.id+'&folder=inbox',{cookie:alice.cookie,expected:404});
 await m('messages/'+received,{cookie:alice.cookie,method:'PATCH',body:{folder:'trash'},expected:404});
 await m('messages/'+received,{cookie:bob.cookie,method:'PATCH',body:{isRead:true,isStarred:true}});
 assert.equal((await m('messages?mailboxId='+bobBox.id+'&folder=starred',{cookie:bob.cookie})).data.messages.length,1);
 for(const folder of ['archive','restore','junk','restore','trash','restore','trash']){
  await m('messages/'+received,{cookie:bob.cookie,method:'PATCH',body:{folder}});
 }
 assert.equal((await m('messages?mailboxId='+bobBox.id+'&folder=trash',{cookie:bob.cookie})).data.messages.length,1);
 await m('messages/'+draft.id,{cookie:alice.cookie,method:'DELETE',body:{},expected:400});
 await m('messages/'+received,{cookie:bob.cookie,method:'DELETE',body:{}});
 assert.equal((await m('messages?mailboxId='+bobBox.id+'&folder=trash',{cookie:bob.cookie})).data.messages.length,0);
 assert.equal((await m('messages?mailboxId='+aliceBox.id+'&folder=sent',{cookie:alice.cookie})).data.messages.length,1);
 // Reply and forward are regular private drafts with actual delivery.
 const reply=(await m('drafts',{cookie:bob.cookie,body:{mailboxId:bobBox.id,subject:'Re: Edited private subject',body:'Reply fixture',recipients:['alice-fixture']},expected:201})).data.draft;
 await m('messages/'+reply.id+'/send',{cookie:bob.cookie,body:{}});
 const forwarded=(await m('drafts',{cookie:alice.cookie,body:{mailboxId:aliceBox.id,subject:'Fwd: reply',body:'Forward fixture',recipients:['bob-fixture']},expected:201})).data.draft;
 await m('messages/'+forwarded.id+'/send',{cookie:alice.cookie,body:{}});
 assert.equal((await m('messages?mailboxId='+bobBox.id+'&folder=inbox',{cookie:bob.cookie})).data.messages.length,1);
 // Self-mail is two distinct owner-scoped Inbox/Sent copies.
 const self=(await m('drafts',{cookie:alice.cookie,body:{mailboxId:aliceBox.id,subject:'Self mail',body:'Private note to myself',recipients:['alice-fixture@diamond.com']},expected:201})).data.draft;
 await m('messages/'+self.id+'/send',{cookie:alice.cookie,body:{}});
 const selfCopies=mail.prepare('SELECT id,direction,owner_id FROM internal_mail_messages WHERE delivery_nonce=(SELECT delivery_nonce FROM internal_mail_messages WHERE id=?)').all(self.id);
 assert.equal(selfCopies.length,2);assert.ok(selfCopies.every(x=>x.owner_id===aliceId));assert.equal(new Set(selfCopies.map(x=>x.id)).size,2);
 const page1=(await m('messages?mailboxId='+aliceBox.id+'&folder=sent&limit=1',{cookie:alice.cookie})).data;
 assert.equal(page1.messages.length,1);assert.ok(page1.nextCursor);
 const page2=(await m('messages?mailboxId='+aliceBox.id+'&folder=sent&limit=1&cursor='+page1.nextCursor,{cookie:alice.cookie})).data;
 assert.equal(page2.messages.length,1);assert.notEqual(page2.messages[0].id,page1.messages[0].id);
 await m('messages?mailboxId='+bobBox.id+'&folder=sent&limit=1&cursor='+page1.nextCursor,{cookie:alice.cookie,expected:404});
 // Atomic budget failure leaves draft and recipient state unchanged.
 const day=new Date().toISOString().slice(0,10);
 mail.prepare("UPDATE internal_mail_budget SET count=ceiling WHERE scope='global-delivered' AND day=?").run(day);
 const limited=(await m('drafts',{cookie:alice.cookie,body:{mailboxId:aliceBox.id,subject:'Limit test',body:'Not delivered',recipients:['bob-fixture']},expected:201})).data.draft;
 await m('messages/'+limited.id+'/send',{cookie:alice.cookie,body:{},expected:429});
 assert.equal(mail.prepare('SELECT status FROM internal_mail_messages WHERE id=?').get(limited.id).status,'draft');
 assert.equal((await m('messages?mailboxId='+bobBox.id+'&folder=inbox',{cookie:bob.cookie})).data.messages.length,1);
 // Storage trigger rollback preserves global + mailbox counters.
 mail.prepare('UPDATE internal_mail_storage SET used_bytes=209715200 WHERE singleton=1').run();
 await m('drafts',{cookie:alice.cookie,body:{mailboxId:aliceBox.id,subject:'Storage cap',body:'Rejected',recipients:[]},expected:409});
 assert.equal(mail.prepare("SELECT COUNT(*) AS n FROM internal_mail_messages WHERE owner_id=?").get(aliceId).n,7);
 mail.prepare('UPDATE internal_mail_storage SET used_bytes=(SELECT COALESCE(SUM(storage_bytes),0) FROM internal_mail_messages) WHERE singleton=1').run();
 const stats=mail.prepare('SELECT used_bytes,message_count FROM internal_mail_storage WHERE singleton=1').get(),actual=mail.prepare('SELECT SUM(storage_bytes) AS bytes,COUNT(*) AS n FROM internal_mail_messages').get();
 assert.equal(stats.used_bytes,actual.bytes);assert.equal(stats.message_count,actual.n);
 // Dedicated mailbox schema never enters identity DB, no ordinary email.
 assert.equal(ids.prepare("SELECT COUNT(*) AS n FROM sqlite_master WHERE name LIKE 'internal_mail%'").get().n,0);
 assert.equal(fakeDeliveries,1);
 mail.prepare("UPDATE internal_mail_budget SET count=ceiling WHERE scope='global-request' AND day=?").run(day);
 await m('session',{cookie:alice.cookie,expected:429});
 console.log('PASS: two genuine signed native/email-verified accounts, encrypted isolated DIAMOND internal delivery, drafts and idempotent send, folders, owner isolation, verified recipient and quota rollback, no external mail.');
}finally{globalThis.fetch=originalFetch;ids?.close();mail?.close();await rm(dir,{recursive:true,force:true});}
