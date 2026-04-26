const crypto = require("crypto");

const ENCRYPTION_KEY = "MYKEY";

function getCipherInfo(cipher) {
  const normalizedCipher = cipher.toLowerCase();
  const match = normalizedCipher.match(/^aes-(128|192|256)-cbc$/);

  if (!match) {
    throw new Error(`Unsupported cipher: ${cipher}`);
  }

  return {
    cipher: normalizedCipher,
    ivLength: 16,
    keyLength: Number(match[1]) / 8,
  };
}

function getPhpCompatibleOpenSslKey(cipher) {
  const { keyLength } = getCipherInfo(cipher);
  const sourceKey = Buffer.from(ENCRYPTION_KEY, "utf8");
  const key = Buffer.alloc(keyLength);

  sourceKey.copy(key, 0, 0, Math.min(sourceKey.length, keyLength));

  return key;
}

function encrypt_value(decryptedValue, cipher = "aes-256-cbc") {
  const { cipher: normalizedCipher, ivLength } = getCipherInfo(cipher);
  const iv = crypto.randomBytes(ivLength);
  const key = getPhpCompatibleOpenSslKey(normalizedCipher);
  const cipherInstance = crypto.createCipheriv(normalizedCipher, key, iv);
  const ciphertextRaw = Buffer.concat([
    cipherInstance.update(String(decryptedValue), "utf8"),
    cipherInstance.final(),
  ]);
  const hmac = crypto
    .createHmac("sha256", ENCRYPTION_KEY)
    .update(ciphertextRaw)
    .digest();
  const encryptedString = Buffer.concat([iv, hmac, ciphertextRaw]).toString("base64");

  return encodeURIComponent(encryptedString);
}

function decrypt_query_values(encryptedValue, cipher = "aes-256-cbc") {
  const { cipher: normalizedCipher, ivLength } = getCipherInfo(cipher);
  const decodedValue = decodeURIComponent(String(encryptedValue));
  const packed = Buffer.from(decodedValue, "base64");

  if (packed.length < ivLength + 32) {
    return false;
  }

  const iv = packed.subarray(0, ivLength);
  const hmac = packed.subarray(ivLength, ivLength + 32);
  const ciphertextRaw = packed.subarray(ivLength + 32);
  const calculatedHmac = crypto
    .createHmac("sha256", ENCRYPTION_KEY)
    .update(ciphertextRaw)
    .digest();

  if (hmac.length !== calculatedHmac.length || !crypto.timingSafeEqual(hmac, calculatedHmac)) {
    return false;
  }

  try {
    const key = getPhpCompatibleOpenSslKey(normalizedCipher);
    const decipher = crypto.createDecipheriv(normalizedCipher, key, iv);

    return Buffer.concat([
      decipher.update(ciphertextRaw),
      decipher.final(),
    ]).toString("utf8");
  } catch (_error) {
    return false;
  }
}

module.exports = {
  encrypt_value,
  decrypt_query_values,
};
