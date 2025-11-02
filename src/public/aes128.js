const el = id => document.getElementById(id);
async function encryptAES256(plaintext){
  const res = await fetch('http://localhost:3000/crypto/aes256', {
    method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify({ plaintext })
  });
  if(!res.ok) throw new Error(res.status);
  return await res.json();
}
async function decryptAES256(obj){
  const res = await fetch('http://localhost:3000/decrypt/aes256', {
    method:'POST', headers:{'Content-Type':'application/json'}, body: JSON.stringify(obj)
  });
  if(!res.ok) throw new Error(res.status);
  return await res.json();
}
document.getElementById('btnEncrypt').addEventListener('click', async ()=>{
  el('output').textContent = 'Solicitando...';
  try{ const out = await encryptAES256(el('plaintext').value || ''); el('output').textContent = JSON.stringify(out, null, 2); }
  catch(e){ el('output').textContent = 'Error: '+e.message }
});
document.getElementById('btnDecrypt').addEventListener('click', async ()=>{
  el('decryptRes').textContent = 'Descifrando...';
  try{ const obj = JSON.parse(el('decryptInput').value); const res = await decryptAES256(obj); el('decryptRes').textContent = res.plaintext; }
  catch(e){ el('decryptRes').textContent = 'Error: '+e.message }
});
