'use strict';
const $ = id => document.getElementById(id);
let sessionId = '', restoreKey = '', busy = false, encoded = false;
const message = text => { $('message').textContent = text; };
const controls = ['encode','decode','copy','copy-restored','clear','try-decode','sample','raw','manual','response','key','review'];
function sync() {
  for (const id of controls) $(id).disabled = busy;
  $('review').disabled = busy || !encoded;
  $('copy').disabled = busy || !encoded || !$('review').checked;
  $('try-decode').disabled = busy || !encoded;
  $('decode').disabled = busy || !sessionId;
  $('copy-restored').disabled = busy || !$('restored').value;
}
function invalidate() {
  encoded = false; $('masked').value = ''; $('counts').textContent = '';
  $('review').checked = false; sync();
}
async function request(path, method='POST', body=null, extra={}) {
  const token = $('key').value;
  if (!token) throw Error('Enter the local service token first.');
  const response = await fetch(path,{method,cache:'no-store',redirect:'error',headers:{Authorization:'Bearer '+token,'Content-Type':'application/json',...extra},body:body?JSON.stringify(body):undefined});
  if(!response.ok) throw Error(response.status===404?'Session missing or expired. Clear and encode again.':'Request failed ('+response.status+').');
  return response.json();
}
async function run(task) {
  if(busy) return;
  busy=true; sync();
  try { await task(); } catch(e){message(e.message);}
  finally {busy=false; sync();}
}
$('encode').addEventListener('click',()=>run(async()=>{
  invalidate();
  const text=$('raw').value;
  if (!text.trim()) throw Error('Add input text.');
  const manual_terms=$('manual').value.split('\n').map(s=>s.trim()).filter(Boolean);
  const body={text,manual_terms};
  if(sessionId){body.session_id=sessionId;body.restore_key=restoreKey;}
  const result=await request('/api/v1/encode','POST',body);
  sessionId=result.session_id;restoreKey=result.restore_key;
  $('masked').value=result.masked_text;encoded=true;
  $('counts').textContent=Object.entries(result.counts).map(([kind,n])=>kind+': '+n).join(' · ')||'No matches detected — review carefully.';
  message('Encoded. Review the result before sending it to an external AI.');
}));
$('decode').addEventListener('click',()=>run(async()=>{
  $('restored').value='';
  if(!sessionId)throw Error('Encode input first.');
  if(!$('response').value.trim())throw Error('Paste an AI response first.');
  const result=await request('/api/v1/decode','POST',{text:$('response').value,session_id:sessionId,restore_key:restoreKey});
  $('restored').value=result.text;
  message('Decoded '+result.restored_count+' occurrences. Unresolved tokens: '+result.unresolved_tokens.length+'.');
}));
async function copy(id){try{await navigator.clipboard.writeText($(id).value);message('Copied.');}catch{message('Clipboard unavailable. Select and copy manually.');}}
$('copy').addEventListener('click',()=>run(()=>copy('masked')));
$('copy-restored').addEventListener('click',()=>run(()=>copy('restored')));
$('review').addEventListener('change',sync);
for(const id of ['raw','manual']) $(id).addEventListener('input',invalidate);
$('response').addEventListener('input',()=>{$('restored').value='';sync();});
$('try-decode').addEventListener('click',()=>{$('response').value=$('masked').value;$('restored').value='';sync();$('response').focus();});
$('sample').addEventListener('click',()=>{$('raw').value='Ad Soyad: Ayşe Örnek\nE-posta: ayse@example.invalid\nTelefon: +90 555 123 45 67';$('manual').value='Ayşe Örnek';invalidate();});
$('clear').addEventListener('click',()=>run(async()=>{
  let deleted=true;
  try{if(sessionId)await request('/api/v1/sessions/'+encodeURIComponent(sessionId),'DELETE',null,{'X-NextShield-Session-Key':restoreKey});}catch{deleted=false;}
  sessionId='';restoreKey='';for(const id of ['raw','manual','masked','response','restored','key'])$(id).value='';
  invalidate();message(deleted?'Session deleted and page cleared.':'Page cleared; server deletion could not be confirmed. Mapping expires automatically.');
}));
sync();
