# Convert PHP Encrypt/Decrypt Functions to Node.js

## Upwork Task Number

27692706

## Job Title

Convert an encrypt and decrypt function from PHP to Node.js.

## Job Description

This project converts the provided PHP encryption and decryption functions into equivalent reusable Node.js functions.

The original PHP functions use OpenSSL encryption, a random IV, HMAC-SHA256 authentication, Base64 encoding, and URL encoding. The Node.js implementation is designed to match that behavior so encrypted values can be exchanged between the PHP and Node.js versions.

## Files

- `attachments/PHP_functions.txt` - original PHP function source provided for conversion.
- `php_functions.php` - runnable PHP reference implementation used by the tests.
- `nodejs_functions.js` - Node.js implementation of the PHP encryption and decryption logic.
- `test.js` - compatibility test that compares PHP and Node.js encryption/decryption results.

## Criteria

- Critical: Provides Node.js functions that match the original PHP encryption and decryption logic.
- Critical: Uses the same cryptographic settings: AES cipher, HMAC-SHA256, and random IV.
- Critical: Output is a URL-encoded Base64 string in the `iv + hmac + ciphertext` format.
- Critical: Decryption includes a timing-safe comparison to verify the HMAC.
- Optional: Code is organized as a clean, reusable Node.js module.

## Implementation Notes

The Node.js module exports:

```js
const {
  encrypt_value,
  decrypt_query_values,
} = require("./nodejs_functions");
```

The default cipher used by the test is:

```text
aes-256-cbc
```

The encrypted output format is:

```text
urlencode(base64(iv + hmac + ciphertext))
```

## Testing

Run the compatibility test with:

```bash
node test.js
```

The test verifies:

- PHP can decrypt PHP output.
- Node.js can decrypt Node.js output.
- Node.js can decrypt PHP output.
- PHP can decrypt Node.js output.
- Tampered encrypted values fail HMAC validation.
