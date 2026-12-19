import fs from 'node:fs';

const subtle = globalThis.crypto.subtle;
const encoder = new TextEncoder();

function fromHex(value) {
  const bytes = new Uint8Array(value.length / 2);
  for (let i = 0; i < bytes.length; i++) bytes[i] = parseInt(value.slice(i * 2, i * 2 + 2), 16);
  return bytes;
}

function toHex(bytes) {
  return Array.from(bytes, byte => byte.toString(16).padStart(2, '0')).join('');
}

function frame(parts) {
  const chunks = [];
  let total = 0;
  for (const part of parts) {
    let data;
    if (part.bytes !== undefined) data = fromHex(part.bytes);
    else if (part.str !== undefined) data = encoder.encode(part.str);
    else data = encoder.encode(String(part.u64));
    const prefix = new Uint8Array(2);
    new DataView(prefix.buffer).setUint16(0, data.length);
    chunks.push(prefix, data);
    total += 2 + data.length;
  }
  const out = new Uint8Array(total);
  let offset = 0;
  for (const chunk of chunks) {
    out.set(chunk, offset);
    offset += chunk.length;
  }
  return out;
}

async function sha256(bytes) {
  return new Uint8Array(await subtle.digest('SHA-256', bytes));
}

async function hkdf(ikm, salt, info) {
  const key = await subtle.importKey('raw', ikm, 'HKDF', false, ['deriveBits']);
  return new Uint8Array(await subtle.deriveBits({
    name: 'HKDF', hash: 'SHA-256', salt, info,
  }, key, 256));
}

function refreshMessage(refresh, overrides = {}) {
  return frame([
    {str: overrides.domain ?? 'skv-refresh-v1'},
    {bytes: overrides.nonce ?? refresh.nonce},
    {bytes: overrides.old_hash ?? refresh.old_hash},
    {bytes: overrides.new_session_hash ?? refresh.new_session_hash},
    {bytes: overrides.returned_refresh_hash ?? refresh.returned_refresh_hash},
  ]);
}

async function main() {
  const input = JSON.parse(fs.readFileSync(0, 'utf8'));
  const inner = await sha256(encoder.encode(input.login.password));
  const loginSalt = fromHex(input.login.nonce);
  const loginKey = await hkdf(
    inner,
    loginSalt,
    encoder.encode('skv-login-v1/server-proof'),
  );
  const hmacKey = await subtle.importKey('raw', loginKey, {name: 'HMAC', hash: 'SHA-256'}, false, ['sign']);
  const sessionHash = await sha256(encoder.encode(input.login.session));
  const refreshHash = await sha256(encoder.encode(input.login.refresh_session));
  const loginMessage = frame([
    {str: 'skv-login-v1'}, {str: input.login.user_name}, {u64: input.login.timestamp},
    {bytes: input.login.nonce}, {bytes: toHex(sessionHash)}, {bytes: toHex(refreshHash)},
    {bytes: input.login.proof_public},
  ]);
  const loginProof = new Uint8Array(await subtle.sign('HMAC', hmacKey, loginMessage));

  const verifyKey = await subtle.importKey(
    'jwk', input.proof_public_jwk,
    {name: 'ECDSA', namedCurve: 'P-256'}, false, ['verify'],
  );
  const verify = async (signatureHex, message) =>
    subtle.verify({name: 'ECDSA', hash: 'SHA-256'}, verifyKey, fromHex(signatureHex), message);

  const refreshSignatureOk = await verify(input.refresh.signature, refreshMessage(input.refresh));
  const refreshWrongDomain = await verify(input.refresh.signature, refreshMessage(input.refresh, {
    domain: 'skv-login-v1',
  }));
  const refreshStaleNonce = await verify(input.refresh.signature, refreshMessage(input.refresh, {
    nonce: input.refresh.other_nonce,
  }));

  process.stdout.write(JSON.stringify({
    login: {
      inner: toHex(inner),
      key: toHex(loginKey),
      proof: toHex(loginProof),
    },
    signatures: {
      refresh_ok: refreshSignatureOk,
      refresh_wrong_domain: refreshWrongDomain,
      refresh_stale_nonce: refreshStaleNonce,
    },
  }));
}

main().catch(error => {
  console.error(error);
  process.exit(1);
});
