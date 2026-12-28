// One worker per attempt. The vault passphrase never enters this worker.
import init, { decryptOpenSsh, supportedOpenSsh } from './wasm/tls.js';

self.onmessage = async ({data: {bytes, password}}) => {
  try {
    try {
      await init();
    } catch {
      self.postMessage('unavailable');
      return;
    }
    if (!password) {
      self.postMessage(supportedOpenSsh(bytes) ? true : 'unsupported');
      return;
    }
    const plain = decryptOpenSsh(bytes, password);
    self.postMessage(plain, [plain.buffer]);
  } catch (error) {
    self.postMessage(error === 'unsupported' ? 'unsupported' : null);
  } finally {
    password?.fill(0);
    bytes.fill(0);
  }
};
