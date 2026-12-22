// Shell test helper: only fixed synthetic data. Caller transfers output via
// an in-memory pipe across a controlled fixture restart, never to a log/file.
import assert from 'node:assert/strict';
import {javaUpstream} from './adapter.mjs';
const api=javaUpstream();
const original='E-posta: test-42@demo.invalid\nKurum üyeliği: Demo Team';
const mode='strict';
if(process.argv[2]==='capture'){
 const mask=await api('/v1/mask',{text:original,mode});
 assert.equal(mask.status,200);
 assert.match(mask.body,/\[NS_PII_/);
 const receipt=mask.headers['x-nextshield-receipt'];
 assert.ok(typeof receipt==='string'&&/^[A-Za-z0-9_-]{64}$/.test(receipt));
 process.stdout.write(JSON.stringify({masked:mask.body,receipt}));
}else if(process.argv[2]==='verify'){
 let raw='';
 for await(const part of process.stdin){raw+=part.toString('utf8');assert.ok(raw.length<=1000);}
 const {masked,receipt}=JSON.parse(raw);
 const restored=await api('/v1/restore',{original,masked,receipt,mode,processed:'Rapor: '+masked});
 assert.equal(restored.status,200);
 assert.equal(restored.body,'Rapor: '+original);
 console.log('PASS one ephemeral synthetic receipt created before restart still validated after restart');
}else process.exitCode=2;
