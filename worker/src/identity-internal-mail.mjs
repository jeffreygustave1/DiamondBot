// DIAMOND-owned internal messages only. No SMTP, external recipients or provider.
const FOLDERS=new Set(['inbox','sent','drafts','archive','junk','trash','starred']);
const UUID=/^[a-f0-9]{8}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{4}-[a-f0-9]{12}$/i;
const USER=/^[a-z0-9._-]{3,32}$/;
const utf8=new TextEncoder(),decoder=new TextDecoder('utf-8',{fatal:true});
const headers={'cache-control':'no-store','x-content-type-options':'nosniff'};
const json=(v,status=200)=>Response.json(v,{status,headers});
const fail=(code,status=400)=>{throw Object.assign(new Error(code),{mailStatus:status,mailCode:code});};
const b64=bytes=>{
 let binary='';for(let i=0;i<bytes.length;i+=4096)binary+=String.fromCharCode(...bytes.subarray(i,i+4096));
 return btoa(binary);
};
const unb64=s=>Uint8Array.from(atob(s),c=>c.charCodeAt(0));
const hex=s=>Uint8Array.from(s.match(/.{2}/g),x=>parseInt(x,16));
const iso=t=>t==null?null:new Date(t).toISOString();
const strBytes=s=>utf8.encode(s).byteLength;
const nonce=()=>crypto.randomUUID();
const limitBytes=16384;
export function mailKeyReady(secret){return typeof secret==='string'&&/^[0-9a-f]{64}$/i.test(secret);}
function inputName(input){
 const value=typeof input==='string'?input.trim().toLowerCase():'';
 const alias=value.endsWith('@diamond.com')?value.slice(0,-12):value;
 if(!USER.test(alias))fail('INVALID_REQUEST');
 return alias;
}
function recipientsOf(input){
 if(!Array.isArray(input)||input.length>5)fail('INVALID_REQUEST');
 const seen=new Set();
 return input.map(item=>{
  if(typeof item==='object'&&(!item||Array.isArray(item)||Object.keys(item).some(k=>!['email','type'].includes(k))||item.type!=='to'))fail('INVALID_REQUEST');
  const name=inputName(typeof item==='string'?item:item.email);
  if(seen.has(name))fail('INVALID_REQUEST');seen.add(name);
  return {email:name,type:'to'};
 });
}
async function readBody(request,max=24576){
 if(request.headers.get('content-type')!=='application/json'||!request.body)fail('INVALID_REQUEST');
 const length=request.headers.get('content-length');if(length&&(!/^\d+$/.test(length)||Number(length)>max))fail('INVALID_REQUEST');
 const reader=request.body.getReader();let total=0;const chunks=[];
 try{for(;;){const {done,value}=await reader.read();if(done)break;total+=value.byteLength;if(total>max){await reader.cancel();fail('INVALID_REQUEST');}chunks.push(value);}}finally{reader.releaseLock();}
 try{const data=new Uint8Array(total);let offset=0;for(const c of chunks){data.set(c,offset);offset+=c.byteLength;}const v=JSON.parse(decoder.decode(data));if(!v||typeof v!=='object'||Array.isArray(v))fail('INVALID_REQUEST');return v;}catch{fail('INVALID_REQUEST');}
}
const exact=(v,keys)=>Object.keys(v).every(k=>keys.includes(k));
function draftFields(v,creation=false){
 if(!exact(v,creation?['mailboxId','subject','body','recipients','clientRequestId']:['mailboxId','subject','body','recipients'])||!UUID.test(v.mailboxId??'')||typeof v.subject!=='string'||v.subject.length>160||typeof v.body!=='string'||strBytes(v.body)>limitBytes||creation&&v.clientRequestId!==undefined&&!UUID.test(v.clientRequestId))fail('INVALID_REQUEST');
 if(/[\0\r\n]/.test(v.subject))fail('INVALID_REQUEST');
 return {mailboxId:v.mailboxId,subject:v.subject,body:v.body,recipients:recipientsOf(v.recipients??[]),clientRequestId:v.clientRequestId??null};
}
function mapped(error){
 if(error?.mailStatus)return json({error:error.mailCode},error.mailStatus);
 const msg=String(error?.message??'');
 if(/mailbox_quota|global_mail_storage_quota/i.test(msg))return json({error:'MAIL_QUOTA_EXCEEDED'},409);
 if(/mail_daily_budget/i.test(msg))return json({error:'TRY_LATER'},429);
 return json({error:'MAIL_UNAVAILABLE'},503);
}
export function createInternalMail({db,identityDb,secret,enabled=false,nativeVerified=async()=>false,now=()=>Date.now()}){
 const configured=enabled&&mailKeyReady(secret)&&db&&identityDb;
 let master,hmacKey;
 async function cryptoKeys(){
  master??=crypto.subtle.importKey('raw',hex(secret),'HKDF',false,['deriveKey']);
  hmacKey??=crypto.subtle.importKey('raw',hex(secret),{name:'HMAC',hash:'SHA-256'},false,['sign']);
  return {master:await master,hmac:await hmacKey};
 }
 const keyCache=new Map();
 async function ownerKey(owner){
  if(!keyCache.has(owner)){
   const {master}=await cryptoKeys();
   keyCache.set(owner,crypto.subtle.deriveKey({name:'HKDF',hash:'SHA-256',salt:utf8.encode('DIAMOND INTERNAL MAIL v1'),info:utf8.encode(owner)},master,{name:'AES-GCM',length:256},false,['encrypt','decrypt']));
  }
  return keyCache.get(owner);
 }
 async function scopeKey(...parts){const {hmac}=await cryptoKeys();return b64(new Uint8Array(await crypto.subtle.sign('HMAC',hmac,utf8.encode(JSON.stringify(['mail-budget-v1',...parts])))));}
 async function encrypt(owner,id,kind,text){
  const iv=crypto.getRandomValues(new Uint8Array(12));
  const encrypted=await crypto.subtle.encrypt({name:'AES-GCM',iv,additionalData:utf8.encode(JSON.stringify(['diamond-mail-v1',owner,id,kind]))},await ownerKey(owner),utf8.encode(text));
  return {iv:b64(iv),cipher:b64(new Uint8Array(encrypted))};
 }
 async function decrypt(owner,id,kind,iv,cipher){
  const result=await crypto.subtle.decrypt({name:'AES-GCM',iv:unb64(iv),additionalData:utf8.encode(JSON.stringify(['diamond-mail-v1',owner,id,kind]))},await ownerKey(owner),unb64(cipher));
  return decoder.decode(result);
 }
 async function envelope(owner,id,summary,body){
  const [s,b]=await Promise.all([encrypt(owner,id,'summary',JSON.stringify(summary)),encrypt(owner,id,'body',body)]);
  return {summary_iv:s.iv,summary_cipher:s.cipher,body_iv:b.iv,body_cipher:b.cipher,body_size:strBytes(body),storage_bytes:s.iv.length+s.cipher.length+b.iv.length+b.cipher.length+512};
 }
 const day=()=>new Date(now()).toISOString().slice(0,10);
 function budget(scope,ceiling,count=1,condition='1=1',args=[]){
  return db.prepare("INSERT INTO internal_mail_budget(scope,day,count,ceiling) SELECT ?,?,?,? WHERE "+condition+" ON CONFLICT(scope,day) DO UPDATE SET count=count+excluded.count").bind(scope,day(),count,ceiling,...args);
 }
 async function requestBudget(owner){
  const key=await scopeKey('request',owner);
  await db.batch([budget('global-request',3000),budget(key,250)]);
 }
 async function writeBudget(owner,kind){
  const key=await scopeKey(kind,owner);
  return [budget('global-'+kind,kind==='draft-write'?1500:3000),budget(key,kind==='draft-write'?100:200)];
 }
 const ownerMailbox=owner=>db.prepare('SELECT id,owner_id,used_bytes,message_count,created_ms FROM internal_mailboxes WHERE owner_id=?').bind(owner).first();
 async function createMailbox(owner){
  let box=await ownerMailbox(owner);
  if(!box){
   await db.prepare('INSERT INTO internal_mailboxes(id,owner_id,created_ms) VALUES(?,?,?) ON CONFLICT(owner_id) DO NOTHING').bind(nonce(),owner,now()).run();
   box=await ownerMailbox(owner);
  }
  if(!box)fail('MAIL_UNAVAILABLE',503);return box;
 }
 async function rowOf(owner,id){
  if(!UUID.test(id))fail('NOT_FOUND',404);
  const row=await db.prepare('SELECT * FROM internal_mail_messages WHERE id=? AND owner_id=?').bind(id,owner).first();
  if(!row)fail('NOT_FOUND',404);return row;
 }
 async function summaryOf(row){return JSON.parse(await decrypt(row.owner_id,row.id,'summary',row.summary_iv,row.summary_cipher));}
 async function listRow(row){
  const summary=await summaryOf(row);
  return {id:row.id,direction:row.direction,status:row.status,from_address:summary.from,subject:summary.subject,body_size:row.body_size,is_read:!!row.is_read,is_starred:!!row.is_starred,created_at:iso(row.created_ms),sent_at:iso(row.sent_ms),folder_key:row.folder};
 }
 async function full(row){
  const summary=await summaryOf(row),body=await decrypt(row.owner_id,row.id,'body',row.body_iv,row.body_cipher);
  return {id:row.id,mailboxId:row.mailbox_id,direction:row.direction,status:row.status,from:summary.from,fromAddress:summary.from,subject:summary.subject,recipients:summary.recipients,body,isRead:!!row.is_read,isStarred:!!row.is_starred,folder:row.folder,createdAt:iso(row.created_ms),sentAt:iso(row.sent_ms)};
 }
 async function createDraft(owner,username,input){
  const v=draftFields(input,true),box=await createMailbox(owner);if(v.mailboxId!==box.id)fail('NOT_FOUND',404);
  if(v.clientRequestId){
   const same=await db.prepare('SELECT * FROM internal_mail_messages WHERE owner_id=? AND client_request_id=?').bind(owner,v.clientRequestId).first();
   if(same)return {draft:await full(same)};
  }
  const id=nonce(),e=await envelope(owner,id,{from:username,subject:v.subject,recipients:v.recipients},v.body),t=now();
  try{
   await db.batch([...(await writeBudget(owner,'draft-write')),
    db.prepare("INSERT INTO internal_mail_messages(id,mailbox_id,owner_id,direction,status,folder,summary_iv,summary_cipher,body_iv,body_cipher,body_size,storage_bytes,is_read,created_ms,updated_ms,client_request_id) VALUES(?,?,?,'outbound','draft','drafts',?,?,?,?,?,?,1,?,?,?)").bind(id,box.id,owner,e.summary_iv,e.summary_cipher,e.body_iv,e.body_cipher,e.body_size,e.storage_bytes,t,t,v.clientRequestId)
   ]);
  }catch(error){
   if(v.clientRequestId){
    const same=await db.prepare('SELECT * FROM internal_mail_messages WHERE owner_id=? AND client_request_id=?').bind(owner,v.clientRequestId).first();
    if(same)return {draft:await full(same)};
   }throw error;
  }
  return {draft:await full(await rowOf(owner,id))};
 }
 async function updateDraft(owner,username,id,input){
  const v=draftFields(input),row=await rowOf(owner,id);
  if(row.mailbox_id!==v.mailboxId)fail('NOT_FOUND',404);
  if(row.status!=='draft'||row.folder!=='drafts')fail('DRAFT_CONFLICT',409);
  const e=await envelope(owner,id,{from:username,subject:v.subject,recipients:v.recipients},v.body);
  const results=await db.batch([...(await writeBudget(owner,'draft-write')),
   db.prepare("UPDATE internal_mail_messages SET summary_iv=?,summary_cipher=?,body_iv=?,body_cipher=?,body_size=?,storage_bytes=?,updated_ms=?,revision=revision+1 WHERE id=? AND owner_id=? AND status='draft' AND folder='drafts' AND revision=?").bind(e.summary_iv,e.summary_cipher,e.body_iv,e.body_cipher,e.body_size,e.storage_bytes,now(),id,owner,row.revision)
  ]);
  if(results.at(-1).meta?.changes!==1)fail('DRAFT_CONFLICT',409);
  return {draft:await full(await rowOf(owner,id))};
 }
 async function send(owner,username,id){
  const row=await rowOf(owner,id);
  if(row.status==='sent'&&row.delivery_nonce)return {ok:true,messageId:id,status:'sent'};
  if(row.status!=='draft'||row.folder!=='drafts')fail('DRAFT_CONFLICT',409);
  const summary=await summaryOf(row),body=await decrypt(owner,id,'body',row.body_iv,row.body_cipher),names=recipientsOf(summary.recipients);
  if(!names.length||(!summary.subject.trim()&&!body.trim()))fail('INVALID_REQUEST');
  const actual=[];
  for(const name of names){
   // Unique username index (COLLATE NOCASE), not directory scan or client claim.
   const u=await identityDb.prepare('SELECT id,username,emailVerified FROM user WHERE username=? COLLATE NOCASE').bind(name.email).first();
   if(!u||!USER.test(String(u.username).toLowerCase())||!(u.emailVerified===1||u.emailVerified===true||await nativeVerified(u.id)))fail('RECIPIENT_UNAVAILABLE',409);
   actual.push({uid:u.id,email:String(u.username).toLowerCase(),type:'to'});
  }
  if(new Set(actual.map(x=>x.uid)).size!==actual.length)fail('INVALID_REQUEST');
  const recipientView=actual.map(({email,type})=>({email,type})),newSummary={from:username,subject:summary.subject,recipients:recipientView};
  const sentEnvelope=await envelope(owner,id,newSummary,body);
  const inbound=await Promise.all(actual.map(async u=>{const rid=nonce();return {...u,id:rid,boxId:nonce(),e:await envelope(u.uid,rid,newSummary,body)};}));
  const delivery=nonce(),t=now(),claim="EXISTS(SELECT 1 FROM internal_mail_messages WHERE id=? AND owner_id=? AND delivery_nonce=? AND status='sent')",args=[id,owner,delivery];
  // Atomic conditional claim and fan-out. Trigger-enforced storage constraints
  // and CHECK-enforced durable budgets roll back the entire D1 batch on error.
  const statements=[
   db.prepare("UPDATE internal_mail_messages SET status='sent',folder='sent',prior_folder=NULL,summary_iv=?,summary_cipher=?,body_iv=?,body_cipher=?,body_size=?,storage_bytes=?,delivery_nonce=?,sent_ms=?,created_ms=?,updated_ms=?,revision=revision+1 WHERE id=? AND owner_id=? AND status='draft' AND folder='drafts' AND revision=?").bind(sentEnvelope.summary_iv,sentEnvelope.summary_cipher,sentEnvelope.body_iv,sentEnvelope.body_cipher,sentEnvelope.body_size,sentEnvelope.storage_bytes,delivery,t,t,t,id,owner,row.revision),
   budget('global-delivered',300,inbound.length,claim,args),
   budget(await scopeKey('sender',owner),30,1,claim,args)
  ];
  for(const u of inbound){
   statements.push(
    budget(await scopeKey('recipient',u.uid),60,1,claim,args),
    budget(await scopeKey('pair',owner,u.uid),10,1,claim,args),
    db.prepare("INSERT INTO internal_mailboxes(id,owner_id,created_ms) SELECT ?,?,? WHERE "+claim+" ON CONFLICT(owner_id) DO NOTHING").bind(u.boxId,u.uid,t,...args),
    db.prepare("INSERT INTO internal_mail_messages(id,mailbox_id,owner_id,direction,status,folder,summary_iv,summary_cipher,body_iv,body_cipher,body_size,storage_bytes,created_ms,updated_ms,sent_ms,delivery_nonce) SELECT ?,id,owner_id,'inbound','received','inbox',?,?,?,?,?,?,?,?,?,? FROM internal_mailboxes WHERE owner_id=? AND "+claim).bind(u.id,u.e.summary_iv,u.e.summary_cipher,u.e.body_iv,u.e.body_cipher,u.e.body_size,u.e.storage_bytes,t,t,t,delivery,u.uid,...args)
   );
  }
  const result=await db.batch(statements);
  if(result[0].meta?.changes!==1){
   const current=await rowOf(owner,id);
   if(current.status==='sent'&&current.delivery_nonce)return {ok:true,messageId:id,status:'sent'};
   fail('DRAFT_CONFLICT',409);
  }
  return {ok:true,messageId:id,status:'sent'};
 }
 async function patch(owner,id,value){
  if(!exact(value,['folder','isRead','isStarred'])||!Object.keys(value).length||('isRead'in value&&typeof value.isRead!=='boolean')||('isStarred'in value&&typeof value.isStarred!=='boolean')||('folder'in value&&!['archive','junk','trash','restore'].includes(value.folder)))fail('INVALID_REQUEST');
  const row=await rowOf(owner,id);
  let folder=row.folder,prior=row.prior_folder;
  if(value.folder){
   if(value.folder==='restore'){
    if(!['archive','junk','trash'].includes(row.folder))fail('INVALID_REQUEST');
    folder=row.prior_folder&&row.prior_folder!=='trash'?row.prior_folder:row.status==='draft'?'drafts':row.direction==='inbound'?'inbox':'sent';
    if(folder==='archive'||folder==='junk'){prior=row.status==='draft'?'drafts':row.direction==='inbound'?'inbox':'sent';}else prior=null;
   }else{
    if(row.status==='draft'&&value.folder!=='trash')fail('INVALID_REQUEST');
    if(row.folder==='trash')fail('INVALID_REQUEST');
    folder=value.folder;prior=row.folder;
   }
  }
  const result=await db.batch([...(await writeBudget(owner,'message-change')),
   db.prepare('UPDATE internal_mail_messages SET folder=?,prior_folder=?,is_read=?,is_starred=?,updated_ms=?,revision=revision+1 WHERE id=? AND owner_id=? AND revision=?').bind(folder,prior,'isRead'in value?Number(value.isRead):row.is_read,'isStarred'in value?Number(value.isStarred):row.is_starred,now(),id,owner,row.revision)
  ]);
  if(result.at(-1).meta?.changes!==1)fail('DRAFT_CONFLICT',409);
  return {ok:true,message:await listRow(await rowOf(owner,id))};
 }
 async function remove(owner,id){
  const row=await rowOf(owner,id);if(row.folder!=='trash')fail('INVALID_REQUEST');
  const results=await db.batch([...(await writeBudget(owner,'message-change')),
   db.prepare("DELETE FROM internal_mail_messages WHERE id=? AND owner_id=? AND folder='trash' AND revision=?").bind(id,owner,row.revision)
  ]);
  if(results.at(-1).meta?.changes!==1)fail('DRAFT_CONFLICT',409);
  return {ok:true};
 }
 async function handle(request,getSession){
  if(!configured)return json({error:'MAIL_UNAVAILABLE'},503);
  const url=new URL(request.url),path=url.pathname.replace(/^\/api\/identity\/mail\//,'');
  if(['cross-site','same-site'].includes(request.headers.get('sec-fetch-site'))||request.headers.get('origin')&&request.headers.get('origin')!=='https://diamondcloud.pages.dev')return json({error:'FORBIDDEN'},403);
  if(request.method!=='GET'&&request.headers.get('origin')!=='https://diamondcloud.pages.dev')return json({error:'FORBIDDEN'},403);
  // Never use body headers or client claims for ownership. Native proof is
  // looked up by authoritative account ID; emailVerified boolean from current session.
  try{
   const session=await getSession(),owner=session?.user?.id,username=String(session?.user?.username??'').toLowerCase();
   if(typeof owner!=='string'||!owner||session?.session?.userId!==owner)return json({error:'AUTHENTICATION_REQUIRED'},401);
   if(!USER.test(username)||!(session.user.emailVerified===true||await nativeVerified(owner)))return json({error:'VERIFIED_ACCOUNT_REQUIRED'},403);
   await requestBudget(owner);
   if(request.method==='GET'&&path==='session')return json({authenticated:true,username,outboundReady:true,transport:'diamond-internal',externalMailReady:false});
   if(request.method==='GET'&&path==='mailboxes'){
    const box=await createMailbox(owner);
    return json({mailboxes:[{id:box.id,address:username,status:'active',quota_bytes:5242880,used_bytes:box.used_bytes,created_at:iso(box.created_ms)}]});
   }
   if(request.method==='GET'&&path==='messages'){
    const folder=url.searchParams.get('folder')??'inbox',id=url.searchParams.get('mailboxId'),limit=Number(url.searchParams.get('limit')??50),cursor=url.searchParams.get('cursor');
    if(!UUID.test(id??'')||!FOLDERS.has(folder)||!Number.isInteger(limit)||limit<1||limit>100||[...url.searchParams.keys()].some(k=>!['folder','mailboxId','limit','cursor'].includes(k)))fail('INVALID_REQUEST');
    let cursorValues=[];
    if(cursor!==null){
     if(cursor.length>100||!/^[A-Za-z0-9_-]+$/.test(cursor))fail('INVALID_REQUEST');
     try{const [time,mid,...extra]=atob(cursor.replaceAll('-','+').replaceAll('_','/')).split('|');const n=Number(time);if(extra.length||!/^[0-9]{1,16}$/.test(time)||!Number.isSafeInteger(n)||!UUID.test(mid))fail('INVALID_REQUEST');cursorValues=[n,n,mid];}catch{fail('INVALID_REQUEST');}
    }
    const box=await ownerMailbox(owner);if(!box||box.id!==id)fail('NOT_FOUND',404);
    const predicate=folder==='starred'?"is_starred=1 AND folder NOT IN ('trash','junk')":"folder=?";
    const query=db.prepare("SELECT id,owner_id,direction,status,folder,summary_iv,summary_cipher,body_size,is_read,is_starred,created_ms,sent_ms FROM internal_mail_messages WHERE owner_id=? AND mailbox_id=? AND "+predicate+(cursorValues.length?" AND (created_ms<? OR (created_ms=? AND id>?))":"")+" ORDER BY created_ms DESC,id LIMIT ?").bind(owner,id,...(folder==='starred'?[]:[folder]),...cursorValues,limit+1);
    const result=await query.all(),rows=result.results??[],page=rows.slice(0,limit),last=page.at(-1);
    const nextCursor=rows.length>limit&&last?btoa(String(last.created_ms)+'|'+last.id).replaceAll('+','-').replaceAll('/','_').replace(/=+$/,''):null;
    return json({messages:await Promise.all(page.map(listRow)),nextCursor});
   }
   const match=/^(messages|drafts)\/([a-f0-9-]{36})(?:\/(body|send))?$/.exec(path);
   if(request.method==='GET'&&match?.[1]==='messages'&&match[3]==='body')return json({message:await full(await rowOf(owner,match[2]))});
   if(request.method==='POST'&&path==='drafts')return json(await createDraft(owner,username,await readBody(request)),201);
   if(request.method==='PATCH'&&match?.[1]==='drafts'&&!match[3])return json(await updateDraft(owner,username,match[2],await readBody(request)));
   if(request.method==='POST'&&match?.[1]==='messages'&&match[3]==='send'){
    if(Object.keys(await readBody(request,256)).length)fail('INVALID_REQUEST');return json(await send(owner,username,match[2]));
   }
   if(request.method==='PATCH'&&match?.[1]==='messages'&&!match[3])return json(await patch(owner,match[2],await readBody(request,512)));
   if(request.method==='DELETE'&&match?.[1]==='messages'&&!match[3]){
    if(Object.keys(await readBody(request,256)).length)fail('INVALID_REQUEST');return json(await remove(owner,match[2]));
   }
   return json({error:'NOT_FOUND'},404);
  }catch(error){return mapped(error);}
 }
 return {handle};
}

