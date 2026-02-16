<?php

class BlindIndex
{
    //Generates a deterministic hash for searching.
    public static function generate($data)
    {
        // 1. Normalize (Lowercase + Trim)
        // Crucial so "Jerr@Gmail.com" matches "jerr@gmail.com"
        $normalized = strtolower(trim($data));

        // 2. Hash using HMAC (Requires Secret Key)
        return hash_hmac(
            'sha256',
            $normalized,
            $_ENV['HASH_SECRET']
        );
    }
}