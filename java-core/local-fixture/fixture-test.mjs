import {generateKeyPairSync, sign} from 'node:crypto';
import http from 'node:http';
import assert from 'node:assert/strict';
import {serverFor,javaUpstream,localIdentity} from './adapter.mjs';

const {publicKey,privateKey}=generateKeyPairSync('rsa',{modulusLength:2048});
const jwk={...publicKey.export({format:'jwk'}),kid:'isolated-test',alg:'RS256',use:'sig'};
const app=serverFor(async()=>({keys:[jwk]}),javaUpstream(),localIdentity('http://nextlife.localhost/id/realms/fixture','fixture-portal'));
await new Promise(r=>app.listen(0,'127.0.0.1',r));
const host='http://nextlife.localhost', now=Math.floor(Date.now()/1000);
const enc=v=>Buffer.from(JSON.stringify(v)).toString('base64url');
function token(roles, azp='fixture-portal') {
 const pair=enc({alg:'RS256',kid:'isolated-test'})+'.'+enc({iss:host+'/id/realms/fixture',typ:'Bearer',azp,sub:'fixture-admin',exp:now+120,iat:now,realm_access:{roles}});
 return 'Bearer '+pair+'.'+sign('RSA-SHA256',Buffer.from(pair),privateKey).toString('base64url');
}
async function request(path,{method='GET',origin=host,auth=token(['NEXTID_SUPERADMIN']),body}={}){
 const payload=body?JSON.stringify(body):undefined;
 return new Promise((resolve,reject)=>{
  const req=http.request({host:'127.0.0.1',port:app.address().port,path,method,headers:{Host:'nextlife.localhost',Origin:origin,...(auth?{Authorization:auth}:{}),...(payload?{'Content-Type':'application/json','Content-Length':Buffer.byteLength(payload)}:{})}},r=>{
   const chunks=[];r.on('data',d=>chunks.push(d));r.on('end',()=>resolve({status:r.statusCode,data:JSON.parse(Buffer.concat(chunks))}));
  });
  req.once('error',reject);req.end(payload);
 });
}
const base='/api/nextshield';
try{
 let healthy=false;
 let lastHealth=0;
 for(let i=0;i<24;i++){
  const result=await request(base+'/health',{auth:null});
  lastHealth=result.status;
  if(result.status===200){healthy=true;break;} await new Promise(r=>setTimeout(r,500));
 }
 assert.equal(healthy,true,"isolated Java readiness; last HTTP status "+lastHealth);
 assert.equal((await request(base+'/health',{method:'POST'})).status,405);
 assert.equal((await request(base+'/health?x=1')).status,404);
 for(const mode of ['normal','strict']){
  const mask=await request(base+'/test/mask',{method:'POST',body:{fixtureId:'contact',mode}});
  assert.equal(mask.status,200,JSON.stringify(mask));
  assert.match(mask.data.masked,/\[NS_PII_/);
  assert.ok(!mask.data.masked.includes('fixture@example.invalid'));
  if(mode==='strict') assert.ok(!mask.data.masked.includes('Fixture Team'));
  const given={...mask.data,processed:'Rapor: '+mask.data.masked};
  const restore=await request(base+'/test/restore',{method:'POST',body:given});
  assert.equal(restore.status,200,JSON.stringify(restore));
  assert.equal(restore.data.restored,'Rapor: '+mask.data.original);
  if(mode==='strict') {
    const [emailToken,organizationToken]=mask.data.masked.match(/\[NS_PII_[A-F0-9]{32}_[0-9]{4}\]/g);
    const processed='Kullanıcının e-posta adresi '+emailToken+' olup '+organizationToken+' kurumuna üyeliği bulunmaktadır.';
    const reword=await request(base+'/test/restore',{method:'POST',body:{...given,processed}});
    assert.equal(reword.status,200,JSON.stringify(reword));
    assert.equal(reword.data.restored,'Kullanıcının e-posta adresi fixture@example.invalid olup Fixture Team kurumuna üyeliği bulunmaktadır.');
    for(const unsafe of [
      processed.replace(organizationToken,emailToken),
      processed.replace(emailToken,emailToken.replace('_0001]','_0099]')),
      processed.replace(organizationToken,''),
      processed+' sample@example.invalid',
      processed+' +90 555 010 0010',
      processed+' https://example.invalid',
      processed+' Arbitrary Name',
    ]) {
      const rejection=await request(base+'/test/restore',{method:'POST',body:{...given,processed:unsafe}});
      assert.equal(rejection.status,422);
      assert.equal(rejection.data.code,'FIXTURE_WORDING_OR_TOKENS_INVALID');
    }
    for(const modified of [
      {...given,original:given.original+'!'},
      {...given,masked:given.masked.replace('_0002]','_0099]')},
      {...given,mode:'normal'}
    ]) assert.equal((await request(base+'/test/restore',{method:'POST',body:modified})).status,422);
  }

  assert.equal((await request(base+'/test/restore',{method:'POST',body:{...given,receipt:'a'.repeat(64)}})).status,422);
  assert.equal((await request(base+'/test/restore',{method:'POST',body:{...given,processed:'unapproved remainder '+mask.data.masked}})).status,422);
 }
 const edited='E-posta: test-42@demo.invalid\nKurum üyeliği: Demo Team';
 for(const mode of ['normal','strict']){
  const masked=await request(base+'/test/mask',{method:'POST',body:{fixtureId:'contact',mode,text:edited}});
  assert.equal(masked.status,200);
  assert.equal(masked.data.original,edited);
  assert.ok(!masked.data.masked.includes('test-42@demo.invalid'));
  assert.equal(masked.data.masked.includes('Demo Team'),mode==='normal');
  const tokens=masked.data.masked.match(/\[NS_PII_[A-F0-9]{32}_[0-9]{4}\]/g);
  assert.equal(tokens.length, mode==='strict'?2:1);
  const quoted = mode==='strict'
    ? 'Kullanıcının e-posta adresi '+tokens[0]+' olup '+tokens[1]+' kurumuna üyeliği bulunmaktadır.'
    : 'Rapor: '+masked.data.masked;
  const handoff={...masked.data,processed:quoted};
  const result=await request(base+'/test/restore',{method:'POST',body:handoff});
  assert.equal(result.status,200);
  assert.equal(result.data.restored,mode==='strict'
    ? 'Kullanıcının e-posta adresi test-42@demo.invalid olup Demo Team kurumuna üyeliği bulunmaktadır.'
    : 'Rapor: '+edited);
  // A different *valid* synthetic source must still fail the original receipt.
  for(const replacement of ['test-43@demo.invalid', 'fixture@example.invalid']){
   const wrong=await request(base+'/test/restore',{method:'POST',body:{...handoff,original:edited.replace('test-42@demo.invalid',replacement)}});
   assert.equal(wrong.status,422);
   assert.equal(wrong.data.code,'RECEIPT_NOT_VERIFIED');
  }
  const alternate=await request(base+'/test/mask',{method:'POST',body:{fixtureId:'contact',mode,text:edited}});
  assert.equal(alternate.status,200);
  assert.notEqual(alternate.data.masked,masked.data.masked);
  const swapped=await request(base+'/test/restore',{method:'POST',body:{...handoff,
    masked:alternate.data.masked,processed:'Rapor: '+alternate.data.masked}});
  assert.equal(swapped.status,422);
  assert.equal(swapped.data.code,'RECEIPT_NOT_VERIFIED');
 }
 const body={fixtureId:'contact',mode:'normal'};
 for(const bad of [
  edited.replace('demo.invalid','demo.com'),
  edited.replace('test-42','arbitrary'),
  edited.replace('Demo Team','Arbitrary Name'),
  edited.replace('test-42@demo.invalid','+90 555 010 0010'),
  edited+'\nextra source',
  edited+'\n',
  edited.replace('test-42@demo.invalid','test-42@anything.invalid'),
  '',
  null
 ]) {
  const result=await request(base+'/test/mask',{method:'POST',body:{...body,text:bad}});
  assert.equal(result.status,422);
  assert.equal(result.data.code,'FIXTURE_ORIGINAL_INVALID');
 }
 assert.equal((await request(base+'/test/mask',{method:'POST',origin:'https://wrong.invalid',body})).status,403);
 assert.equal((await request(base+'/test/mask',{method:'POST',auth:null,body})).status,401);
 assert.equal((await request(base+'/test/mask',{method:'POST',auth:token(['nextshield.view']),body})).status,403);
 assert.equal((await request(base+'/test/mask',{method:'POST',auth:token(['NEXTID_SUPERADMIN'],'other-app'),body})).status,401);
 assert.equal((await request(base+'/test/mask',{method:'POST',body:{fixtureId:'unapproved',mode:'normal'}})).status,422);
 assert.equal((await request(base+'/test/mask',{method:'POST',body:{...body,text:'unapproved'}})).status,422);
 assert.equal((await request(base+'/mask',{method:'POST',body})).status,404);
 console.log('PASS real canonical Java mTLS health, normal/deep mask and strict template, editable bounded synthetic source and legacy restoration; wrong valid original or cross-session first mask rejected by Java receipt; altered/missing/duplicate tokens and raw email, phone, URL rejected; absent/wrong portal JWT or role, unapproved input, foreign origin and bad receipt rejected');
}finally{await new Promise(r=>app.close(r));}
