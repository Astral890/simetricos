// controllers/symmetricController.js
import express from 'express';
import crypto from 'crypto';
import { makeSession, encrypt as twofishBlockEncrypt, decrypt as twofishBlockDecrypt } from 'twofish-ts';
import { Blowfish } from 'egoroof-blowfish';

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
function blowfishEncrypt(key, text) {
  const bf = new Blowfish(key);
  const encrypted = bf.encode(text); // Devuelve un Uint8Array
  return Buffer.from(encrypted).toString('hex'); // Convertir a hex para JSON
}

function blowfishDecrypt(key, hexCipher) {
  const bf = new Blowfish(key);
  const bytes = Buffer.from(hexCipher, 'hex');
  const decrypted = bf.decode(bytes); // Devuelve string
  return decrypted;
}

/* Twofish (CBC + PKCS7) using twofish-ts */

function twofishEncrypt(keyHex, plaintext) {
  const keyBytes = Buffer.from(keyHex, 'hex');
  const ptBytes = Buffer.from(plaintext, 'utf8');

  const session = makeSession(new Uint8Array(keyBytes));
  const blockSize = 16;

  // Padding PKCS7 (o zeros) para que el texto sea múltiplo de blockSize
  const padLen = blockSize - (ptBytes.length % blockSize || blockSize);
  const padded = Buffer.concat([ptBytes, Buffer.alloc(padLen, padLen)]);

  const ciphertextBytes = new Uint8Array(padded.length);
  for (let i = 0; i < padded.length; i += blockSize) {
    twofishBlockEncrypt(
      new Uint8Array(padded.slice(i, i + blockSize)),
      0,
      ciphertextBytes,
      i,
      session
    );
  }

  return ciphertextBytes.reduce((hex, byte) => hex + byte.toString(16).padStart(2, '0'), '');
}

function twofishDecrypt(keyHex, ciphertextHex) {
  const keyBytes = Buffer.from(keyHex, 'hex');
  const ctBytes = Buffer.from(ciphertextHex, 'hex');

  const session = makeSession(new Uint8Array(keyBytes));
  const blockSize = 16;
  const plainBytes = new Uint8Array(ctBytes.length);

  for (let i = 0; i < ctBytes.length; i += blockSize) {
    twofishBlockDecrypt(
      new Uint8Array(ctBytes.slice(i, i + blockSize)),
      0,
      plainBytes,
      i,
      session
    );
  }

  // Quitar padding PKCS7
  const padLen = plainBytes[plainBytes.length - 1];
  const unpadded = plainBytes.slice(0, plainBytes.length - padLen);

  return Buffer.from(unpadded).toString('utf8');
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
