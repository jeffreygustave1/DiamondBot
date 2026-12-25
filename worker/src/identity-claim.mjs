// Legacy DIAMOND ID completion: never changes email verification or account ownership.
const json=(body,status=200)=>Response.json(body,{status,headers:{"cache-control":"no-store","x-content-type-options":"nosniff"}});
export async function claimLegacyId(request,{origin,getSession,db,now=()=>Date.now()}){
  if(request.method!=="POST")return json({error:"METHOD_NOT_ALLOWED"},405);
  if(request.headers.get("origin")!==origin||request.headers.get("content-type")!=="application/json")return json({error:"FORBIDDEN"},403);
  const length=Number(request.headers.get("content-length")||0);
  if(!Number.isFinite(length)||length>512)return json({error:"INVALID_ID"},400);
  let data;
  try{const raw=await request.text();if(raw.length>512)throw Error();data=JSON.parse(raw);}catch{return json({error:"INVALID_ID"},400);}
  if(!data||Object.keys(data).length!==1||typeof data.username!=="string"||!/^[A-Za-z0-9._-]{3,32}$/.test(data.username))return json({error:"INVALID_ID"},400);
  const session=await getSession();
  const created=new Date(session?.session?.createdAt ?? NaN).getTime(),expires=new Date(session?.session?.expiresAt ?? NaN).getTime(),time=now();
  if(!session?.user?.id||!Number.isFinite(created)||!Number.isFinite(expires)||time<created||time-created>5*60*1000||expires<=time)return json({error:"SIGN_IN_AGAIN"},401);
  const id=session.user.id;
  // The unique username index and atomic guarded update prevent double claims and collisions.
  const username=data.username.toLowerCase();
  try{
    const result=await db.prepare("UPDATE user SET username = ?, displayUsername = ?, updatedAt = ? WHERE id = ? AND (username IS NULL OR trim(username) = '') AND EXISTS (SELECT 1 FROM account WHERE userId = user.id AND providerId = 'credential' AND length(coalesce(password,'')) > 0)")
      .bind(username,data.username,new Date(time).toISOString(),id).run();
    if(!result.success||result.meta?.changes!==1)return json({error:"ID_UNAVAILABLE_OR_ALREADY_SET"},409);
  }catch(e){
    if(/UNIQUE constraint|SQLITE_CONSTRAINT/i.test(String(e)))return json({error:"ID_UNAVAILABLE_OR_ALREADY_SET"},409);
    throw e;
  }
  return json({ok:true,username,verificationUnchanged:true});
}
