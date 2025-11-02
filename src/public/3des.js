const el = id => document.getElementById(id);
async function enc(plaintext){
  const res = await fetch('http://localhost:3000/crypto/3des', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ plaintext })});
  if(!res.ok) throw new Error(res.status);
  return await res.json();
}
async function dec(obj){
  const res = await fetch('http://localhost:3000/decrypt/3des', { method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(obj)});
  if(!res.ok) throw new Error(res.status);
  return await res.json();
}
document.getElementById('btnEncrypt').addEventListener('click', async ()=>{
  el('output').textContent='Solicitando...';
  try{ const o = await enc(el('plaintext').value||''); el('output').textContent=JSON.stringify(o,null,2); }catch(e){ el('output').textContent='Error:'+e.message}
});
document.getElementById('btnEncrypt').addEventListener('dblclick', ()=>{}); // no-op
document.getElementById('btnEncrypt').addEventListener('click', ()=>{}); // safe
document.getElementById('btnEncrypt').addEventListener('click', ()=>{}); 
document.getElementById('btnEncrypt').addEventListener('click', ()=>{}); 

document.getElementById('decryptInput').addEventListener('change', ()=>{ /* use manual decrypt in console or implement button */ });
