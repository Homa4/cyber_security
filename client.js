const net = require("net");
const crypto = require("crypto");
const readline = require("readline");

// ---------- Допоміжні функції ----------

// Повідомлення передаються як JSON-рядки, розділені '\n'
function send(socket, obj) {
  socket.write(JSON.stringify(obj) + "\n");
}

function onMessages(socket, handler) {
  let buf = "";
  socket.on("data", (chunk) => {
    buf += chunk.toString();
    let i;
    while ((i = buf.indexOf("\n")) >= 0) {
      const line = buf.slice(0, i);
      buf = buf.slice(i + 1);
      if (line) handler(JSON.parse(line));
    }
  });
}

// Крок 5: сеансовий ключ = HKDF(premaster, salt = clientRandom || serverRandom)
function deriveSessionKey(premaster, clientRandom, serverRandom) {
  const salt = Buffer.concat([
    Buffer.from(clientRandom, "hex"),
    Buffer.from(serverRandom, "hex"),
  ]);
  return Buffer.from(
    crypto.hkdfSync("sha256", premaster, salt, "tls-sim session key", 32),
  );
}

// Симетричне шифрування AES-256-GCM (шифрування + цілісність)
function encrypt(key, plaintext) {
  const iv = crypto.randomBytes(12);
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  const data = Buffer.concat([
    cipher.update(plaintext, "utf8"),
    cipher.final(),
  ]);
  return {
    iv: iv.toString("hex"),
    data: data.toString("hex"),
    tag: cipher.getAuthTag().toString("hex"),
  };
}

function decrypt(key, { iv, data, tag }) {
  const decipher = crypto.createDecipheriv(
    "aes-256-gcm",
    key,
    Buffer.from(iv, "hex"),
  );
  decipher.setAuthTag(Buffer.from(tag, "hex"));
  return Buffer.concat([
    decipher.update(Buffer.from(data, "hex")),
    decipher.final(),
  ]).toString("utf8");
}

// ---------- Основна логіка ----------
const socket = net.connect(4000, "localhost");
const state = {};

socket.on("connect", () => {
  // Крок 1: client hello з випадковим рядком
  state.clientRandom = crypto.randomBytes(32).toString("hex");
  send(socket, { type: "client_hello", random: state.clientRandom });
  console.log("[client] -> client_hello");
});

onMessages(socket, (msg) => {
  switch (msg.type) {
    case "server_hello": {
      console.log("[client] server random:", msg.random);
      // Крок 3: перевірка сертифіката — у базовому варіанті пропускаємо
      // це лише імітація тож сертифікатів немає
      // Крок 4: premaster, зашифрований публічним ключем сервера
      const premaster = crypto.randomBytes(48);
      const encrypted = crypto.publicEncrypt(
        {
          key: msg.publicKey,
          padding: crypto.constants.RSA_PKCS1_OAEP_PADDING,
          oaepHash: "sha256",
        },
        premaster,
      );
      send(socket, { type: "premaster", data: encrypted.toString("hex") });

      // Крок 5: сеансовий ключ
      state.key = deriveSessionKey(premaster, state.clientRandom, msg.random);
      console.log("[client] session key:", state.key.toString("hex"));

      // Крок 6: "готовий", зашифрований сеансовим ключем
      send(socket, {
        type: "finished",
        payload: encrypt(state.key, "client finished"),
      });
      break;
    }

    case "finished": {
      const text = decrypt(state.key, msg.payload);
      if (text !== "server finished") throw new Error("handshake failed");
      console.log("[client] отримано:", text);
      console.log(
        "[client] рукостискання завершено. Пишіть повідомлення (exit — вихід):",
      );
      startChat();
      break;
    }

    case "data":
      console.log("[client] <-", decrypt(state.key, msg.payload));
      break;
  }
});

// Крок 7: передача даних захищеним каналом
function startChat() {
  const rl = readline.createInterface({ input: process.stdin });
  rl.on("line", (line) => {
    if (line === "exit") {
      rl.close();
      return socket.end();
    }
    send(socket, { type: "data", payload: encrypt(state.key, line) });
  });
}
