const assert = require("assert/strict");
const { execFileSync } = require("child_process");
const { encrypt_value, decrypt_query_values } = require("./nodejs_functions");

const CIPHER = "aes-256-cbc";
const CASES = [
  "",
  "hello world",
  "contains spaces and punctuation !@#$%^&*()",
  "slashes / plus + equals = percent %",
  "1234567890",
  JSON.stringify({ id: 123, name: "Test User", active: true }),
];

function runPhp(command, value, cipher = CIPHER) {
  const output = execFileSync(
    "php",
    ["php_functions.php", command, value, cipher],
    {
      cwd: __dirname,
      encoding: "utf8",
    },
  );

  return JSON.parse(output);
}

function tamperEncryptedValue(encryptedValue) {
  const packed = Buffer.from(decodeURIComponent(encryptedValue), "base64");

  packed[packed.length - 1] ^= 1;

  return encodeURIComponent(packed.toString("base64"));
}

for (const value of CASES) {
  const encryptedFromPhp = runPhp("encrypt", value);
  const encryptedFromNode = encrypt_value(value, CIPHER);

  assert.equal(
    runPhp("decrypt", encryptedFromPhp),
    value,
    "PHP should decrypt PHP output",
  );
  assert.equal(
    decrypt_query_values(encryptedFromNode, CIPHER),
    value,
    "Node should decrypt Node output",
  );
  assert.equal(
    decrypt_query_values(encryptedFromPhp, CIPHER),
    value,
    "Node should decrypt PHP output",
  );
  assert.equal(
    runPhp("decrypt", encryptedFromNode),
    value,
    "PHP should decrypt Node output",
  );
}

const tamperedValue = tamperEncryptedValue(encrypt_value("tamper", CIPHER));

assert.equal(decrypt_query_values(tamperedValue, CIPHER), false);
assert.equal(runPhp("decrypt", tamperedValue), false);

console.log(`All ${CASES.length} PHP/Node compatibility cases passed.`);
