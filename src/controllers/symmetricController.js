// controllers/symmetricController.js
import express from 'express';
import crypto from 'crypto';
import Twofish from 'twofish-ts';
import Blowfish from 'egoroof-blowfish';

const router = express.Router();

/* --- Helpers --- */
const rndHex = n => crypto.randomBytes(n).toString('hex');

/* AES-GCM helpers (AEAD) */
function aesGcmEncrypt(keyHex, plaintext, algorithm='aes-256-gcm'){
  const key = Buffer.from(keyHex,'hex');
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv(algorithm, key, iv, { authTagLength: 16 });
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { algorithm, key: keyHex, iv: iv.toString('hex'), ciphertext: ciphertext.toString('hex'), tag: tag.toString('hex') };
}
function aesGcmDecrypt(keyHex, ivHex, ciphertextHex, tagHex, algorithm='aes-256-gcm'){
  const key = Buffer.from(keyHex,'hex');
  const iv = Buffer.from(ivHex,'hex');
  const tag = Buffer.from(tagHex,'hex');
  const decipher = crypto.createDecipheriv(algorithm, key, iv, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(Buffer.from(ciphertextHex,'hex')), decipher.final()]);
  return pt.toString('utf8');
}

/* 3DES (DES-EDE3-CBC) */
function tripleDesEncrypt(keyHex, plaintext){
  const key = Buffer.from(keyHex,'hex'); // 24 bytes
  const iv = crypto.randomBytes(8);
  const cipher = crypto.createCipheriv('des-ede3-cbc', key, iv);
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return { algorithm:'des-ede3-cbc', key: keyHex, iv: iv.toString('hex'), ciphertext: ciphertext.toString('hex') };
}
function tripleDesDecrypt(keyHex, ivHex, ciphertextHex){
  const key = Buffer.from(keyHex,'hex');
  const iv = Buffer.from(ivHex,'hex');
  const decipher = crypto.createDecipheriv('des-ede3-cbc', key, iv);
  const pt = Buffer.concat([decipher.update(Buffer.from(ciphertextHex,'hex')), decipher.final()]);
  return pt.toString('utf8');
}

/* ChaCha20-Poly1305 (AEAD) */
function chachaEncrypt(keyHex, plaintext){
  const key = Buffer.from(keyHex,'hex'); // 32 bytes
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('chacha20-poly1305', key, iv, { authTagLength: 16 });
  const ciphertext = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  const tag = cipher.getAuthTag();
  return { algorithm:'chacha20-poly1305', key: keyHex, iv: iv.toString('hex'), ciphertext: ciphertext.toString('hex'), tag: tag.toString('hex') };
}
function chachaDecrypt(keyHex, ivHex, ciphertextHex, tagHex){
  const key = Buffer.from(keyHex,'hex');
  const iv = Buffer.from(ivHex,'hex');
  const tag = Buffer.from(tagHex,'hex');
  const decipher = crypto.createDecipheriv('chacha20-poly1305', key, iv, { authTagLength: 16 });
  decipher.setAuthTag(tag);
  const pt = Buffer.concat([decipher.update(Buffer.from(ciphertextHex,'hex')), decipher.final()]);
  return pt.toString('utf8');
}

/* Blowfish (CBC + PKCS5) using egoroof-blowfish (string key) */
function blowfishEncrypt(keyStr, plaintext){
  const bf = new Blowfish(keyStr, Blowfish.MODE.CBC, Blowfish.PADDING.PKCS5);
  const iv = crypto.randomBytes(8);
  const cipherBuf = bf.encode(plaintext, Blowfish.TYPE.UINT8ARRAY, iv);
  return { algorithm:'blowfish-cbc', key: keyStr, iv: iv.toString('hex'), ciphertext: Buffer.from(cipherBuf).toString('hex') };
}
function blowfishDecrypt(keyStr, ivHex, ciphertextHex){
  const bf = new Blowfish(keyStr, Blowfish.MODE.CBC, Blowfish.PADDING.PKCS5);
  const iv = Buffer.from(ivHex,'hex');
  const decoded = bf.decode(Buffer.from(ciphertextHex,'hex'), Blowfish.TYPE.UINT8ARRAY, iv);
  // decoded is Uint8Array
  return Buffer.from(decoded).toString('utf8');
}

/* Twofish (CBC + PKCS7) using twofish-ts */
function twofishEncrypt(keyHex, plaintext){
  const key = Buffer.from(keyHex,'hex');
  const tf = new Twofish(key);
  const blockSize = 16;
  const iv = crypto.randomBytes(blockSize);
  const pt = Buffer.from(plaintext, 'utf8');
  const padLen = blockSize - (pt.length % blockSize || blockSize);
  const padded = Buffer.concat([pt, Buffer.alloc(padLen, padLen)]);
  const outBlocks = [];
  let prev = iv;
  for(let i=0;i<padded.length;i+=blockSize){
    const block = padded.slice(i,i+blockSize);
    const xored = Buffer.from(block.map((b,idx)=> b ^ prev[idx]));
    const enc = Buffer.from(tf.encryptBlock(xored));
    outBlocks.push(enc);
    prev = enc;
  }
  return { algorithm:'twofish-cbc', key: keyHex, iv: iv.toString('hex'), ciphertext: Buffer.concat(outBlocks).toString('hex') };
}
function twofishDecrypt(keyHex, ivHex, ciphertextHex){
  const key = Buffer.from(keyHex,'hex');
  const tf = new Twofish(key);
  const blockSize = 16;
  const iv = Buffer.from(ivHex,'hex');
  const ct = Buffer.from(ciphertextHex,'hex');
  const out = [];
  let prev = iv;
  for(let i=0;i<ct.length;i+=blockSize){
    const block = ct.slice(i,i+blockSize);
    const dec = Buffer.from(tf.decryptBlock(block));
    const plain = Buffer.from(dec.map((b,idx)=> b ^ prev[idx]));
    out.push(plain);
    prev = block;
  }
  const padded = Buffer.concat(out);
  const padLen = padded[padded.length-1];
  return padded.slice(0, padded.length - padLen).toString('utf8');
}

/* --- Routes --- */
/* Encrypt endpoints */
router.post('/aes128', (req,res)=>{
  const { plaintext } = req.body;
  if(!plaintext) return res.status(400).json({ error:'plaintext required' });
  const key = crypto.randomBytes(16).toString('hex');
  res.json(aesGcmEncrypt(key, plaintext, 'aes-128-gcm'));
});
router.post('/aes256', (req,res)=>{
  const { plaintext } = req.body;
  if(!plaintext) return res.status(400).json({ error:'plaintext required' });
  const key = crypto.randomBytes(32).toString('hex');
  res.json(aesGcmEncrypt(key, plaintext, 'aes-256-gcm'));
});
router.post('/3des', (req,res)=>{
  const { plaintext } = req.body;
  if(!plaintext) return res.status(400).json({ error:'plaintext required' });
  const key = crypto.randomBytes(24).toString('hex');
  res.json(tripleDesEncrypt(key, plaintext));
});
router.post('/chacha20', (req,res)=>{
  const { plaintext } = req.body;
  if(!plaintext) return res.status(400).json({ error:'plaintext required' });
  const key = crypto.randomBytes(32).toString('hex');
  res.json(chachaEncrypt(key, plaintext));
});
router.post('/blowfish', (req,res)=>{
  const { plaintext, key } = req.body;
  if(!plaintext) return res.status(400).json({ error:'plaintext required' });
  const keyStr = key || rndHex(16);
  res.json(blowfishEncrypt(keyStr, plaintext));
});
router.post('/twofish', (req,res)=>{
  const { plaintext, key } = req.body;
  if(!plaintext) return res.status(400).json({ error:'plaintext required' });
  const keyHex = key || crypto.randomBytes(32).toString('hex');
  res.json(twofishEncrypt(keyHex, plaintext));
});

/* Decrypt endpoints */
router.post('/decrypt/aes128', (req,res)=>{
  const { key, iv, ciphertext, tag } = req.body;
  try{ res.json({ plaintext: aesGcmDecrypt(key, iv, ciphertext, tag, 'aes-128-gcm') }); }
  catch(e){ res.status(400).json({ error: e.message }); }
});
router.post('/decrypt/aes256', (req,res)=>{
  const { key, iv, ciphertext, tag } = req.body;
  try{ res.json({ plaintext: aesGcmDecrypt(key, iv, ciphertext, tag, 'aes-256-gcm') }); }
  catch(e){ res.status(400).json({ error: e.message }); }
});
router.post('/decrypt/3des', (req,res)=>{
  const { key, iv, ciphertext } = req.body;
  try{ res.json({ plaintext: tripleDesDecrypt(key, iv, ciphertext) }); }
  catch(e){ res.status(400).json({ error: e.message }); }
});
router.post('/decrypt/chacha20', (req,res)=>{
  const { key, iv, ciphertext, tag } = req.body;
  try{ res.json({ plaintext: chachaDecrypt(key, iv, ciphertext, tag) }); }
  catch(e){ res.status(400).json({ error: e.message }); }
});
router.post('/decrypt/blowfish', (req,res)=>{
  const { key, iv, ciphertext } = req.body;
  try{ res.json({ plaintext: blowfishDecrypt(key, iv, ciphertext) }); }
  catch(e){ res.status(400).json({ error: e.message }); }
});
router.post('/decrypt/twofish', (req,res)=>{
  const { key, iv, ciphertext } = req.body;
  try{ res.json({ plaintext: twofishDecrypt(key, iv, ciphertext) }); }
  catch(e){ res.status(400).json({ error: e.message }); }
});

export default router;
