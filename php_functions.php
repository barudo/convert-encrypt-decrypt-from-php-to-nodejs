<?php

class PHPFunctions
{
    private const ENCRYPTION_KEY = 'MYKEY';

    public function encrypt_value($decrypted_value, $cipher)
    {
        $encryption_key = self::ENCRYPTION_KEY;
        $ivlen = openssl_cipher_iv_length($cipher);

        if ($ivlen === false) {
            return false;
        }

        $iv = openssl_random_pseudo_bytes($ivlen);
        $ciphertext_raw = openssl_encrypt($decrypted_value, $cipher, $encryption_key, OPENSSL_RAW_DATA, $iv);

        if ($ciphertext_raw === false) {
            return false;
        }

        $hmac = hash_hmac('sha256', $ciphertext_raw, $encryption_key, true);
        $encrypted_string = base64_encode($iv . $hmac . $ciphertext_raw);

        return rawurlencode($encrypted_string);
    }

    public function decrypt_query_values($encrypted_value, $cipher)
    {
        $encryption_key = self::ENCRYPTION_KEY;
        $decoded_value = rawurldecode($encrypted_value);
        $c = base64_decode($decoded_value, true);
        $ivlen = openssl_cipher_iv_length($cipher);

        if ($ivlen === false || $c === false) {
            return false;
        }

        $iv = substr($c, 0, $ivlen);
        if (strlen($iv) != $ivlen) {
            return false;
        }

        $hmac = substr($c, $ivlen, $sha2len = 32);
        $ciphertext_raw = substr($c, $ivlen + $sha2len);
        $original_plaintext = openssl_decrypt($ciphertext_raw, $cipher, $encryption_key, OPENSSL_RAW_DATA, $iv);
        $calcmac = hash_hmac('sha256', $ciphertext_raw, $encryption_key, true);

        if (hash_equals($hmac, $calcmac)) {
            return $original_plaintext;
        }

        return false;
    }
}

if (PHP_SAPI === 'cli' && realpath($argv[0]) === __FILE__) {
    $command = $argv[1] ?? null;
    $value = $argv[2] ?? '';
    $cipher = $argv[3] ?? 'aes-256-cbc';
    $functions = new PHPFunctions();

    if ($command === 'encrypt') {
        echo json_encode($functions->encrypt_value($value, $cipher));
        exit;
    }

    if ($command === 'decrypt') {
        echo json_encode($functions->decrypt_query_values($value, $cipher));
        exit;
    }

    fwrite(STDERR, "Usage: php php_functions.php <encrypt|decrypt> <value> [cipher]\n");
    exit(1);
}
