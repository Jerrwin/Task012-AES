<?php

class AES
{
    // The encryption method
    private static $method = "AES-256-CBC";

    /**
     * Encrypts data: Returns Base64( IV + EncryptedData )
     */
    public static function encrypt($data)
    {
        $key = $_ENV['ENCRYPTION_KEY'] ?? null;

        // Validate Key (Must be 32 bytes / 64 hex chars)
        if (!$key || strlen(hex2bin($key)) !== 32) {
            throw new Exception("Invalid Encryption Key. Must be 32 bytes (64 hex characters).");
        }

        // 1. Generate Random IV (16 bytes)
        $ivLength = openssl_cipher_iv_length(self::$method);
        $iv = random_bytes($ivLength);

        // 2. Encrypt
        $encryptedRaw = openssl_encrypt($data, self::$method, hex2bin($key), 0, $iv);

        // 3. Return IV + Cipher
        return base64_encode($iv . $encryptedRaw);
    }

    /**
     * Decrypts data: Extracts IV and returns Original Text
     */
    public static function decrypt($encryptedData)
    {
        $key = $_ENV['ENCRYPTION_KEY'] ?? null;

        // 1. Decode
        $data = base64_decode($encryptedData);

        // 2. Extract IV (First 16 bytes)
        $ivLength = openssl_cipher_iv_length(self::$method);
        $iv = substr($data, 0, $ivLength);

        // 3. Extract Cipher
        $cipherText = substr($data, $ivLength);

        // 4. Decrypt
        return openssl_decrypt($cipherText, self::$method, hex2bin($key), 0, $iv);
    }
}