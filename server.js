const net = require('net');
const crypto = require('crypto');

// ---------- Допоміжні функції ----------

// Повідомлення передаються як JSON-рядки, розділені '\n'
function send(socket, obj) {
  socket.write(JSON.stringify(obj) + '\n');
}

function onMessages(socket, handler) {
  let buf = '';
  socket.on('data', (chunk) => {
    buf += chunk.toString();
    let i;
    while ((i = buf.indexOf('\n')) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      if (line) handler(JSON.parse(line));
    }
  });
}

// Крок 5: сеансовий ключ = HKDF(premaster, salt = clientRandom || serverRandom)
function deriveSessionKey(premaster, clientRandom, serverRandom) {
  const salt = Buffer.concat([
    Buffer.from(clientRandom, 'hex'),
    Buffer.from(serverRandom, 'hex'),
  ]);
  return Buffer.from(crypto.hkdfSync('sha256', premaster, salt, 'tls-sim session key', 32));
}

// Симетричне шифрування AES-256-GCM (шифрування + цілісність)
function encrypt(key, plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv('aes-256-gcm', key, iv);
  const data = Buffer.concat([cipher.update(plaintext, 'utf8'), cipher.final()]);
  return {
    iv: iv.toString('hex'),
    data: data.toString('hex'),
    tag: cipher.getAuthTag().toString('hex'),
  };
}

function decrypt(key, { iv, data, tag }) {
  const decipher = crypto.createDecipheriv('aes-256-gcm', key, Buffer.from(iv, 'hex'));
  decipher.setAuthTag(Buffer.from(tag, 'hex'));
  return Buffer.concat([
    decipher.update(Buffer.from(data, 'hex')),
    decipher.final(),
  ]).toString('utf8');
}

// ---------- Основна логіка ----------
const PORT = 4000;

net.createServer((socket) => {
  const state = {};
  console.log('[server] клієнт підключився');

  onMessages(socket, (msg) => {
    switch (msg.type) {
      // Крок 1 → 2: отримали client hello, відповідаємо server hello + public key
      case 'client_hello': {
        state.clientRandom = msg.random;
        state.serverRandom = crypto.randomBytes(32).toString('hex');
        const { publicKey, privateKey } = crypto.generateKeyPairSync('rsa', {
          modulusLength: 2048,
          publicKeyEncoding: { type: 'spki', format: 'pem' },
          privateKeyEncoding: { type: 'pkcs8', format: 'pem' },
        });
        state.privateKey = privateKey;
        console.log('[server] client random:', msg.random);
        send(socket, { type: 'server_hello', random: state.serverRandom, publicKey });
        break;
      }

      // Крок 4: розшифровуємо premaster приватним ключем, крок 5: генеруємо сеансовий ключ
      case 'premaster': {
        const premaster = crypto.privateDecrypt(
          { key: state.privateKey, padding: crypto.constants.RSA_PKCS1_OAEP_PADDING, oaepHash: 'sha256' },
          Buffer.from(msg.data, 'hex'),
        );
        state.key = deriveSessionKey(premaster, state.clientRandom, state.serverRandom);
        console.log('[server] premaster розшифровано, session key:', state.key.toString('hex'));
        break;
      }

      // Крок 6: перевіряємо "готовий" клієнта і відправляємо свій
      case 'finished': {
        const text = decrypt(state.key, msg.payload);
        if (text !== 'client finished') throw new Error('handshake failed');
        console.log('[server] отримано:', text);
        send(socket, { type: 'finished', payload: encrypt(state.key, 'server finished') });
        console.log('[server] рукостискання завершено, захищений канал встановлено');
        break;
      }

      // Крок 7: захищений канал — чат
      case 'data': {
        const text = decrypt(state.key, msg.payload);
        console.log('[server] <-', text);
        send(socket, { type: 'data', payload: encrypt(state.key, `echo: ${text}`) });
        break;
      }
    }
  });

  socket.on('end', () => console.log('[server] клієнт відключився'));
}).listen(PORT, () => console.log(`[server] слухає порт ${PORT}`));
