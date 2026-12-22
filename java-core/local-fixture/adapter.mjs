import http from 'node:http';
import https from 'node:https';
import {readFileSync} from 'node:fs';
import {createPublicKey, verify} from 'node:crypto';
import {pathToFileURL} from 'node:url';

const portal='http://nextlife.localhost';
const demoEmail='fixture@example.invalid';
const demoOrganization='Fixture Team';
const fixed='E-posta: '+demoEmail+'\nKurum üyeliği: '+demoOrganization;
const canAdmin=new Set(['NEXTID_SUPERADMIN','NEXTID_APP_SUPERADMIN','NEXTID_ADMIN','nextlife.admin']);
const modes=new Set(['normal','strict']);
const prefixes=['','Rapor: ','Özet: ','Report: ','Summary: '];
const postPaths=new Set(['/api/nextshield/test/mask','/api/nextshield/test/restore']);
const healthPath='/api/nextshield/health';
const boundedMs=1600;
const j64=/^[A-Za-z0-9_-]+$/;

function outbound(wire, options, body, max) {
  return new Promise((resolve,reject)=>{
    const req=wire.request({...options,agent:false},res=>{
      const chunks=[]; let len=0;
      res.on('data',chunk=>{len+=chunk.length;if(len>max)req.destroy(new Error('limit'));else chunks.push(chunk);});
      res.once('end',()=>{clearTimeout(timer);resolve({status:res.statusCode,body:Buffer.concat(chunks).toString('utf8'),headers:res.headers});});
      res.once('error',()=>{clearTimeout(timer);reject(new Error('unavailable'));});
    });
    const timer=setTimeout(()=>req.destroy(new Error('timeout')),boundedMs);
    req.once('error',()=>{clearTimeout(timer);reject(new Error('unavailable'));});
    req.end(body);
  });
}

export function localIdentity(issuer, clientId) {
  const id = new URL(issuer);
  if(id.origin!==portal || !/^\/id\/realms\/[A-Za-z0-9_-]{1,64}$/.test(id.pathname)
    || id.search || id.hash || id.username || id.password
    || typeof clientId!=='string' || !/^[A-Za-z0-9_.-]{1,100}$/.test(clientId))
      throw new Error('invalid local NextID authority');
  return {issuer:id.href,clientId,publicKeys:id.pathname+'/protocol/openid-connect/certs'};
}

function authToken(value,identity) {
  if(typeof value!=='string' || !value.startsWith('Bearer ') || value.length>14200) return null;
  const parts=value.slice(7).split('.');
  if(parts.length!==3 || !parts.every(p=>j64.test(p))) return null;
  try {
    const h=JSON.parse(Buffer.from(parts[0],'base64url'));
    const c=JSON.parse(Buffer.from(parts[1],'base64url'));
    const now=Date.now()/1000;
    if(h?.alg!=='RS256'||typeof h?.kid!=='string'||!/^[A-Za-z0-9_-]{1,120}$/.test(h.kid)
      ||c?.iss!==identity.issuer||c?.azp!==identity.clientId||c?.typ!=='Bearer'||typeof c?.sub!=='string'||!c.sub
      ||!Number.isFinite(c?.exp)||c.exp<now||!Number.isFinite(c?.iat)||c.iat>now+45
      || (c.nbf!==undefined && (!Number.isFinite(c.nbf)||c.nbf>now+45))) return null;
    const roles=c?.realm_access?.roles;
    return {h,roles,parts};
  } catch {return null;}
}

async function authenticate(value, jwks, identity) {
  const candidate=authToken(value,identity);
  if(!candidate)return 401;
  const ks=await jwks();
  const matches=Array.isArray(ks?.keys)?ks.keys.filter(k=>k?.kid===candidate.h.kid&&k.kty==='RSA'&&k.alg==='RS256'&&k.use==='sig'):[];
  if(matches.length!==1)return 401;
  const [h,p,s]=candidate.parts;
  if(!verify('RSA-SHA256',Buffer.from(h+'.'+p),createPublicKey({key:matches[0],format:'jwk'}),Buffer.from(s,'base64url')))return 401;
  return Array.isArray(candidate.roles)&&candidate.roles.some(r=>canAdmin.has(r))?200:403;
}

const testAddress = /^(?:fixture|test|demo|sample|example)(?:[._+-][A-Za-z0-9]{1,8}){0,3}@(?:(?:fixture|test|demo|sample|example|lab|sandbox)(?:-[0-9]{1,3})?\.){1,2}invalid$/i;
const testOrg = /^(?:Fixture|Demo|Sample|Test|Example) (?:Team|Lab|Group|Unit)$/u;

function syntheticOriginal(value) {
  if(typeof value!=='string'||Buffer.byteLength(value)>140)return null;
  const match=/^E-posta: ([^\r\n]+)\nKurum üyeliği: ([^\r\n]+)$/u.exec(value);
  if(!match||match[0]!==value||!testAddress.test(match[1])||!testOrg.test(match[2]))return null;
  return {original:value,email:match[1],organization:match[2]};
}

function acceptedMask(masked, mode, fixture) {
  if(typeof masked!=='string'||masked.length>512)return false;
  const normal=/^E-posta: \[NS_PII_[A-F0-9]{32}_0001\]\nKurum üyeliği: ([^\r\n]+)$/u;
  const strict=/^E-posta: \[NS_PII_([A-F0-9]{32})_0001\]\nKurum üyeliği: \[NS_PII_\1_0002\]$/u;
  const match=(mode==='strict'?strict:normal).exec(masked);
  return !!match&&match[0]===masked&&(mode==='strict'||match[1]===fixture.organization);
}

const tokenPattern = /\[NS_PII_[A-F0-9]{32}_[0-9]{4}\]/g;
const neutralWords = new Set((
  'kullanıcının kullanıcı e-posta posta adresi adres kayıt kaydı kayıtlı olup ve ile kurum kurumuna '
  + 'kurumu kurumda kurumun üyeliği üyedir üyesidir üyelik bulunmaktadır bulunur mevcut var '
  + 'rapor özet sonuç doğrulanan doğrulandı bilgiler bilgi sentetik örnek şu bu '
  + 'user users email e-mail address is and the a member membership organization '
  + 'institution report summary result verified synthetic example of has belongs to'
).split(' '));

function fixtureRestoreExpected(masked, processed, mode, fixture) {
  if (!acceptedMask(masked,mode,fixture) || typeof processed!=='string' || Buffer.byteLength(processed)>420)
    return null;
  // Compatibility for earlier, exactly fixed sample transformations.
  for (const prefix of prefixes) if (processed===prefix+masked) return prefix+fixture.original;
  const expected=masked.match(tokenPattern) ?? [];
  const supplied=processed.match(tokenPattern) ?? [];
  if (expected.length!==(mode==='strict'?2:1) || supplied.length!==expected.length
       || new Set(supplied).size!==supplied.length || !supplied.every(t=>expected.includes(t)))
    return null;
  let wording=processed.replace(tokenPattern,' ');
  // Normal mode did not mask the synthetic organization, so the exact validated fixture name
  // can be preserved without admitting any other arbitrary user-provided text.
  if(mode==='normal'){
    const parts=wording.split(fixture.organization);
    if(parts.length>2)return null;
    wording=parts.join(' ');
  }
  if (!/^[\p{L} \n.,:;-]*$/u.test(wording)) return null;
  const words=wording.toLocaleLowerCase('tr-TR').split(/[\s.,:;]+/u).filter(Boolean);
  if (!words.every(w=>neutralWords.has(w))) return null;
  return processed.replace(tokenPattern, t=>t===expected[0] ? fixture.email : fixture.organization);
}

function response(res,code,payload) {
  const encoded=JSON.stringify(payload);
  res.writeHead(code,{'Content-Type':'application/json; charset=utf-8','Cache-Control':'no-store',
    'X-Content-Type-Options':'nosniff','Cross-Origin-Resource-Policy':'same-origin'});
  res.end(encoded);
}
function objectOf(data,names) {
  return !!data && typeof data==='object' && !Array.isArray(data)
    && Object.keys(data).sort().join('|')===[...names].sort().join('|');
}
async function read(req) {
  const bytes=[];let length=0;
  for await(const chunk of req){length+=chunk.length;if(length>2048)throw new Error('limit');bytes.push(chunk);}
  return JSON.parse(new TextDecoder('utf-8',{fatal:true}).decode(Buffer.concat(bytes)));
}

export function serverFor(jwks, upstream, identity) {
  return http.createServer({requestTimeout:3000,headersTimeout:2000,maxHeaderSize:20000},async(req,res)=>{
    try {
      if(req.headers.host!=='nextlife.localhost') return response(res,403,{code:'LOCAL_ONLY'});
      if(req.headers['transfer-encoding'])return response(res,400,{code:'BODY_NOT_ALLOWED'});
      if(req.url===healthPath){
        if(req.method!=='GET')return response(res,405,{code:'METHOD_NOT_ALLOWED'});
        if(Number(req.headers['content-length']||0)!==0)return response(res,400,{code:'BODY_NOT_ALLOWED'});
        const check=await upstream('/v1/health');
        return check.status===200&&check.body==='OK'
          ?response(res,200,{status:'ok',service:'nextshield',scope:'local-synthetic-java-mtls'})
          :response(res,503,{code:'SHIELD_UNAVAILABLE'});
      }
      if(!postPaths.has(req.url))return response(res,404,{code:'NOT_FOUND'});
      if(req.method!=='POST')return response(res,405,{code:'METHOD_NOT_ALLOWED'});
      if(req.headers.origin!==portal || (req.headers['sec-fetch-site']&&req.headers['sec-fetch-site']!=='same-origin'))
        return response(res,403,{code:'SAME_ORIGIN_REQUIRED'});
      if(!/^application\/json(?:;\s*charset=utf-8)?$/i.test(req.headers['content-type']||''))
        return response(res,415,{code:'JSON_REQUIRED'});
      const length=Number(req.headers['content-length']);
      if(!Number.isSafeInteger(length)||length<2||length>2048)return response(res,413,{code:'FIXTURE_REQUEST_LIMIT'});
      const authorized=await authenticate(req.headers.authorization,jwks,identity);
      if(authorized!==200)return response(res,authorized,{code:authorized===401?'NEXTID_REQUIRED':'LOCAL_ADMIN_REQUIRED'});
      let data;
      try{data=await read(req);}catch{return response(res,400,{code:'INVALID_JSON'});}
      if(req.url.endsWith('/mask')){
        if((!objectOf(data,['fixtureId','mode'])&&!objectOf(data,['fixtureId','mode','text']))||data.fixtureId!=='contact'||!modes.has(data.mode))
          return response(res,422,{code:'FIXTURE_REQUIRED'});
        const fixture=syntheticOriginal(Object.hasOwn(data,'text')?data.text:fixed);
        if(!fixture)return response(res,422,{code:'FIXTURE_ORIGINAL_INVALID'});
        const r=await upstream('/v1/mask',{text:fixture.original,mode:data.mode});
        if(r.status!==200)return response(res,503,{code:'SHIELD_UNAVAILABLE'});
        const receipt=r.headers['x-nextshield-receipt'];
        if(typeof receipt!=='string'||receipt.length!==64||!j64.test(receipt)||!acceptedMask(r.body,data.mode,fixture))
          return response(res,503,{code:'FIXTURE_MASK_NOT_VERIFIED'});
        return response(res,200,{original:fixture.original,masked:r.body,receipt,mode:data.mode});
      }
      if(!objectOf(data,['original','masked','processed','mode','receipt'])||!modes.has(data.mode)
        ||typeof data.receipt!=='string'||data.receipt.length!==64||!j64.test(data.receipt))
        return response(res,422,{code:'FIXTURE_REQUIRED'});
      const fixture=syntheticOriginal(data.original);
      if(!fixture)return response(res,422,{code:'FIXTURE_ORIGINAL_INVALID'});
      if(!acceptedMask(data.masked,data.mode,fixture))return response(res,422,{code:'FIXTURE_REQUIRED'});
      const expected=fixtureRestoreExpected(data.masked,data.processed,data.mode,fixture);
      if(expected===null)return response(res,422,{code:'FIXTURE_WORDING_OR_TOKENS_INVALID'});
      const r=await upstream('/v1/restore',{original:fixture.original,masked:data.masked,processed:data.processed,mode:data.mode,receipt:data.receipt});
      if(r.status!==200)return response(res,r.status===422?422:503,{code:r.status===422?'RECEIPT_NOT_VERIFIED':'SHIELD_UNAVAILABLE'});
      if(r.body!==expected)return response(res,503,{code:'FIXTURE_RESTORE_NOT_VERIFIED'});
      return response(res,200,{restored:r.body});
    } catch { if(!res.headersSent)response(res,503,{code:'LOCAL_PROBE_UNAVAILABLE'}); else res.destroy(); }
  });
}

export function javaUpstream(dir='/fixture') {
  const ca=readFileSync(dir+'/server.crt'), cert=readFileSync(dir+'/client.crt'), key=readFileSync(dir+'/client.key');
  return (path,data)=>{
    const body=data?new URLSearchParams(data).toString():undefined;
    const headers=data?{'Content-Type':'application/x-www-form-urlencoded','Content-Length':Buffer.byteLength(body)}:{};
    return outbound(https,{hostname:'127.0.0.1',port:8443,servername:'nextshield-synthetic.internal',
      ca,cert,key,minVersion:'TLSv1.3',
      method:data?'POST':'GET',path,headers},body,2048);
  };
}

if(import.meta.url===pathToFileURL(process.argv[1]||'').href){
  const identity=localIdentity(process.env.NEXTSHIELD_FIXTURE_ISSUER,process.env.NEXTSHIELD_FIXTURE_PORTAL_CLIENT);
  const j=async()=>{
    const r=await outbound(http,{hostname:'nextshield-local-jwks',port:80,method:'GET',path:identity.publicKeys,
      headers:{Host:'nextlife.localhost',Accept:'application/json'}},undefined,32000);
    if(r.status!==200)throw new Error('authority unavailable');
    return JSON.parse(r.body);
  };
  serverFor(j,javaUpstream(),identity).listen(8080,'0.0.0.0');
}
