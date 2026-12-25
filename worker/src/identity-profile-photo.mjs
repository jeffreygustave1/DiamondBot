// Strict baseline JPEG validator for browser canvas re-encoding. No metadata,
// progressive/multiple scans, arithmetic coding, embedded thumbnails, restart
// intervals or trailing payload; validate entropy to the exact declared dimensions.
const MAX_BYTES=131072,MAX_DIM=512;
const NO_STORE={"cache-control":"private, no-store","x-content-type-options":"nosniff","cross-origin-resource-policy":"same-origin","vary":"Cookie","referrer-policy":"no-referrer"};
const reply=(error,status)=>Response.json({error},{status,headers:NO_STORE});
const invalid=()=>{throw Error("invalid jpeg");};
const okID=v=>typeof v==="string"&&v.length>0&&v.length<=200&&!/[\x00-\x1f\x7f]/.test(v);
const dayOf=t=>new Date(t).toISOString().slice(0,10);
const u16=(b,p)=>b[p]*256+b[p+1];
export function validateProfileJPEG(b){
 try{
  if(!(b instanceof Uint8Array)||b.length<16||b.length>MAX_BYTES||b[0]!==255||b[1]!==216)return null;
  const quant=new Set(),huffman=new Map();let frame=null,p=2,jfif=false;
  while(p<b.length){
   if(b[p++]!==255)invalid();
   const marker=b[p++];if(p+2>b.length)invalid();
   const n=u16(b,p),start=p+2,end=p+n;if(n<2||end>b.length)invalid();
   if(marker===224){
    // Canonical JFIF APP0 only; no thumbnail, extension or arbitrary metadata.
    if(jfif||frame||quant.size||huffman.size||n!==16||String.fromCharCode(...b.subarray(start,start+5))!=="JFIF\0"||b[start+5]!==1||b[start+6]>2||b[start+7]>2||!u16(b,start+8)||!u16(b,start+10)||b[start+12]||b[start+13])invalid();
    jfif=true;
   }else if(marker===219){
    if(n<67)invalid();let q=start;
    while(q<end){const info=b[q++];if(info>3||q+64>end||quant.has(info))invalid();if(b.subarray(q,q+64).some(v=>!v))invalid();quant.add(info);q+=64;}
   }else if(marker===192){
    if(frame||n<11||b[start]!==8)invalid();
    const height=u16(b,start+1),width=u16(b,start+3),count=b[start+5];
    if(!width||!height||width>MAX_DIM||height>MAX_DIM||![1,3].includes(count)||n!==8+count*3)invalid();
    const components=new Map();let maxH=0,maxV=0,total=0;
    for(let k=0;k<count;k++){
     const at=start+6+k*3,id=b[at],h=b[at+1]>>4,v=b[at+1]&15,table=b[at+2];
     if(components.has(id)||h<1||v<1||h>2||v>2||table>3)invalid();
     if(count===1&&(h!==1||v!==1))invalid();
     components.set(id,{h,v,table});total+=h*v;maxH=Math.max(maxH,h);maxV=Math.max(maxV,v);
    }
    if(total>6||[...components.values()].some(c=>maxH%c.h||maxV%c.v))invalid();
    frame={height,width,components,maxH,maxV};
   }else if(marker===196){
    if(n<20)invalid();let q=start;
    while(q<end){
     const info=b[q++],kind=info>>4,id=info&15;
     if(kind>1||id>3||huffman.has(info)||q+16>end)invalid();
     const counts=b.subarray(q,q+16);q+=16;const count=counts.reduce((a,x)=>a+x,0);
     if(!count||count>256||q+count>end)invalid();
     let code=0;const table=new Map(),seen=new Set();
     for(let len=1;len<=16;len++){
      const size=counts[len-1];
      if(code+size>=2**len)invalid(); // no oversubscription or all-ones code
      for(let k=0;k<size;k++){
       const symbol=b[q++];if(seen.has(symbol))invalid();seen.add(symbol);
       if(kind===0&&symbol>11||kind===1&&(symbol&15)>10||kind===1&&(symbol&15)===0&&symbol!==0&&symbol!==240)invalid();
       table.set((1<<len)+code++,symbol);
      }code*=2;
     }huffman.set(info,table);
    }
   }else if(marker===218){
    if(!frame||n<8)invalid();const count=b[start],components=frame.components;
    if(count!==components.size||n!==6+2*count||b[end-3]!==0||b[end-2]!==63||b[end-1]!==0)invalid();
    const scans=[],seen=new Set();
    for(let i=0;i<count;i++){
     const index=start+1+2*i,id=b[index],info=b[index+1],component=components.get(id),dc=huffman.get(info>>4),ac=huffman.get(16+(info&15));
     if(!component||seen.has(id)||!dc||!ac||!quant.has(component.table))invalid();
     seen.add(id);scans.push({...component,dc,ac,predictor:0});
    }
    let pos=end,bitCount=0,current=0;
    const bit=()=>{
     if(!bitCount){
      if(pos>=b.length)invalid();
      current=b[pos++];
      if(current===255){if(b[pos++]!==0)invalid();}
      bitCount=8;
     }return current>>--bitCount&1;
    };
    const symbol=table=>{
     let code=1;for(let len=1;len<=16;len++){code=code*2+bit();const val=table.get(code);if(val!==undefined)return val;}invalid();
    };
    const value=size=>{
     if(!size)return 0;let v=0;for(let j=0;j<size;j++)v=v*2+bit();return v<2**(size-1)?v-(2**size-1):v;
    };
    // Validate every expected block, including complete AC runs and bounded DC.
    const mcus=Math.ceil(frame.width/(8*frame.maxH))*Math.ceil(frame.height/(8*frame.maxV));
    for(let m=0;m<mcus;m++)for(const c of scans)for(let k=0;k<c.h*c.v;k++){
     c.predictor+=value(symbol(c.dc));if(c.predictor<-2047||c.predictor>2047)invalid();
     let i=1;while(i<64){
      const s=symbol(c.ac);if(s===0)break;if(s===240){i+=16;if(i>64)invalid();continue;}
      i+=(s>>4);if(i>=64)invalid();value(s&15);i++;
     }
    }
    // Only one-filled alignment bits and exactly EOI are allowed.
    if(bitCount&&((current&((1<<bitCount)-1))!==((1<<bitCount)-1)))invalid();
    if(pos+2!==b.length||b[pos]!==255||b[pos+1]!==217)invalid();
    return {width:frame.width,height:frame.height};
   }else invalid();
   p=end;
  }
  return null;
 }catch{return null;}
}
// Browser canvas encoders may add one small RGB ICC profile even after a
// re-encode. Discard that entire segment before strict validation/storage;
// no ICC contents reach a decoder, are persisted, or get re-served.
export function normalizeProfileJPEG(input){
 if(!(input instanceof Uint8Array)||input.length>MAX_BYTES||input[0]!==255||input[1]!==216)return null;
 let p=2,strip=null;
 while(p+4<=input.length){
  if(input[p]!==255)return null;
  const marker=input[p+1],size=u16(input,p+2),end=p+2+size,start=p+4;
  if(size<2||end>input.length)return null;
  if(marker===218)break;
  if(marker===226){
   // ICC_PROFILE, single chunk, bounded RGB profile with exact declared size.
   // Header checks identify the expected browser profile; remainder is ignored.
   if(strip||size<144||size>8192||String.fromCharCode(...input.subarray(start,start+12))!=="ICC_PROFILE\0"||input[start+12]!==1||input[start+13]!==1)return null;
   const icc=start+14,declared=new DataView(input.buffer,input.byteOffset+icc,4).getUint32(0);
   if(declared!==end-icc||String.fromCharCode(...input.subarray(icc+16,icc+20))!=="RGB "||String.fromCharCode(...input.subarray(icc+36,icc+40))!=="acsp")return null;
   strip=[p,end];
  }
  p=end;
 }
 let bytes=input;
 if(strip){bytes=new Uint8Array(input.length-(strip[1]-strip[0]));bytes.set(input.subarray(0,strip[0]));bytes.set(input.subarray(strip[1]),strip[0]);}
 const dimensions=validateProfileJPEG(bytes);
 return dimensions?{...dimensions,bytes}:null;
}
async function boundedBody(request){
 const length=request.headers.get("content-length");
 if(length!==null&&(!/^\d+$/.test(length)||Number(length)>MAX_BYTES))return null;
 if(!request.body)return new Uint8Array();
 const reader=request.body.getReader(),buf=new Uint8Array(MAX_BYTES);let size=0;
 try{
  for(;;){const {value,done}=await reader.read();if(done)break;if(size+value.byteLength>MAX_BYTES){await reader.cancel();return null;}buf.set(value,size);size+=value.byteLength;}
  if(length!==null&&Number(length)!==size)return new Uint8Array();
  return buf.slice(0,size);
 }finally{reader.releaseLock();}
}
const LIVE="SELECT 1 FROM session s JOIN user u ON u.id=s.userId WHERE s.id=? AND s.userId=? AND datetime(s.expiresAt)>datetime(?)";
function storedBytes(raw){
 if(raw instanceof Uint8Array)return raw;
 if(raw instanceof ArrayBuffer)return new Uint8Array(raw);
 if(Array.isArray(raw)&&raw.length<=MAX_BYTES&&raw.every(v=>Number.isInteger(v)&&v>=0&&v<=255))return Uint8Array.from(raw);
 return null;
}
export async function handleProfilePhoto(request,{origin,db,getSession,now=()=>Date.now(),scopedGuard=null}={}){
 if(request.method!=="GET"&&request.method!=="POST")return new Response(null,{status:405,headers:{...NO_STORE,allow:"GET, POST"}});
 if(new URL(request.url).search)return reply("INVALID_REQUEST",400);
 if(request.headers.has("origin")&&request.headers.get("origin")!==origin||request.method==="POST"&&request.headers.get("origin")!==origin)return reply("FORBIDDEN",403);
 if(request.method==="POST"&&(request.headers.get("content-type")!=="image/jpeg"||(request.headers.has("content-encoding")&&request.headers.get("content-encoding")!=="identity")))return reply("JPEG_REQUIRED",415);
 try{
  // Authorization is server-derived, real Better Auth getSession with disableCookieCache.
  // Native full sessions need not have an externally verified backup email. Scoped
  // native bootstrap cookies are not full member sessions and never pass this check.
  const live=LIVE+(scopedGuard?' AND '+scopedGuard.sql:'');
  const proof=stamp=>scopedGuard?scopedGuard.args(stamp):[];
  const auth=await getSession(),uid=auth?.user?.id,sid=auth?.session?.id,t=now(),stamp=new Date(t).toISOString();
  if(!okID(uid)||!okID(sid)||auth.session.userId!==uid||!Number.isFinite(Date.parse(auth.session.expiresAt))||Date.parse(auth.session.expiresAt)<=t)return reply("SIGN_IN_REQUIRED",401);
  if(!await db.prepare(live).bind(sid,uid,stamp,...proof(stamp)).first())return reply("SIGN_IN_REQUIRED",401);
  if(request.method==="GET"){
   const row=await db.prepare("SELECT p.jpeg,p.width,p.height FROM identity_profile_photo p WHERE p.user_id=? AND EXISTS("+live+")").bind(uid,sid,uid,stamp,...proof(stamp)).first();
   if(!row)return reply("NO_PROFILE_PHOTO",404);
   const bytes=storedBytes(row.jpeg),dimensions=bytes&&validateProfileJPEG(bytes);
   if(!dimensions||dimensions.width!==row.width||dimensions.height!==row.height)return reply("PHOTO_UNAVAILABLE",503);
   return new Response(bytes,{headers:{...NO_STORE,"content-type":"image/jpeg","content-disposition":"inline","content-length":String(bytes.length)}});
  }
  const uploaded=await boundedBody(request);if(!uploaded)return reply("PHOTO_TOO_LARGE",413);
  const dimensions=normalizeProfileJPEG(uploaded);if(!dimensions)return reply("INVALID_JPEG",415);
  const bytes=dimensions.bytes;
  // Atomic fresh-session check + durable global/account reservation + one-owner BLOB upsert.
  // Existing accounts can replace their own slot even at the global storage ceiling.
  const time=now(),fresh=new Date(time).toISOString(),day=dayOf(time),op=crypto.randomUUID();
  const reserve=db.prepare("INSERT INTO identity_profile_photo_write(operation_id,user_id,day,created_ms) SELECT ?,?,?,? WHERE EXISTS("+live+") AND (SELECT COUNT(*) FROM identity_profile_photo_write WHERE day=?)<100 AND (SELECT COUNT(*) FROM identity_profile_photo_write WHERE user_id=? AND day=?)<5 AND NOT EXISTS(SELECT 1 FROM identity_profile_photo_write WHERE user_id=? AND day>=? AND created_ms>?) AND (EXISTS(SELECT 1 FROM identity_profile_photo WHERE user_id=?) OR (SELECT COUNT(*) FROM identity_profile_photo)<512)").bind(op,uid,day,time,sid,uid,fresh,...proof(fresh),day,uid,day,uid,dayOf(time-30000),time-30000,uid);
  const write=db.prepare("INSERT INTO identity_profile_photo(user_id,jpeg,width,height,updated_ms) SELECT ?,?,?,?,? WHERE EXISTS(SELECT 1 FROM identity_profile_photo_write WHERE operation_id=? AND user_id=?) ON CONFLICT(user_id) DO UPDATE SET jpeg=excluded.jpeg,width=excluded.width,height=excluded.height,updated_ms=excluded.updated_ms").bind(uid,bytes,dimensions.width,dimensions.height,time,op,uid);
  const results=await db.batch([reserve,write]);
  if(results[0]?.meta?.changes!==1||results[1]?.meta?.changes!==1)return reply("PHOTO_LIMIT_REACHED",429);
  // Bounded retention only after successful writes, no refunds of current day.
  try{await db.prepare("DELETE FROM identity_profile_photo_write WHERE operation_id IN (SELECT operation_id FROM identity_profile_photo_write WHERE day<? LIMIT 100)").bind(dayOf(time-8*86400000)).run();}catch{}
  return Response.json({ok:true},{headers:NO_STORE});
 }catch{return reply("PHOTO_UNAVAILABLE",503);}
}
