const crypto = require("crypto");

function legacyDigest(data) {
  return crypto.createHash("md5").update(data).digest("hex");
}

function newKeyPair() {
  return crypto.generateKeyPairSync("rsa", {
    modulusLength: 1024,
  });
}

function encrypt(data, key, iv) {
  const cipher = crypto.createCipheriv("aes-256-gcm", key, iv);
  return cipher.update(data);
}
