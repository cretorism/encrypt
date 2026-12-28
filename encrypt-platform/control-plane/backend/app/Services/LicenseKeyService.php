<?php

namespace App\Services;

class LicenseKeyService
{
    // Unambiguous Crockford-like Base32 alphabet (no I, L, O, U).
    private const ALPHABET = 'ABCDEFGHJKMNPQRSTVWXYZ0123456789';

    /**
     * Generates a high-entropy license key formatted as ENC-XXXXX-XXXXX-XXXXX-XXXXX-XXXXXX
     * (~130 bits CSPRNG entropy).
     */
    public function generate(): array
    {
        $raw = '';
        $max = strlen(self::ALPHABET) - 1;
        for ($i = 0; $i < 26; $i++) {
            $raw .= self::ALPHABET[random_int(0, $max)];
        }

        $formatted = sprintf(
            'ENC-%s-%s-%s-%s-%s',
            substr($raw, 0, 5),
            substr($raw, 5, 5),
            substr($raw, 10, 5),
            substr($raw, 15, 5),
            substr($raw, 20, 6),
        );

        return [
            'plaintext' => $formatted,
            'prefix' => substr($formatted, 0, 12),
            'hash_sha256' => $this->hash($formatted),
        ];
    }

    public function normalize(string $key): string
    {
        return strtoupper(trim($key));
    }

    public function hash(string $key): string
    {
        return hash('sha256', $this->normalize($key));
    }

    public function matches(string $plaintext, string $expectedHash): bool
    {
        return hash_equals($expectedHash, $this->hash($plaintext));
    }
}
