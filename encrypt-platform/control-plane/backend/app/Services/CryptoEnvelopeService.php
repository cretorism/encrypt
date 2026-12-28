<?php

namespace App\Services;

use RuntimeException;

/**
 * Cryptographic operations matching artifact-spec/v1/spec.md byte-for-byte:
 * - Ed25519 detached signatures with domain separation
 * - X25519-HKDF-SHA256-AES-256-GCM sealed DEK envelopes
 */
class CryptoEnvelopeService
{
    /**
     * Load a raw private key from a protected local file (stored as raw binary or canonical base64).
     * Rejects symlinks, non-regular files, overly permissive modes, unexpected owners, and
     * malformed key material without ever modifying permissions or leaking key contents.
     */
    public function loadPrivateKey(string $path, int $expectedLength, ?int $expectedOwnerUid = null): string
    {
        if ($expectedLength <= 0) {
            throw new RuntimeException('Expected private key length must be positive.');
        }
        if ($path === '' || str_contains($path, "\0") || ! str_starts_with($path, '/') || preg_match('#(^|/)\.\.(/|$)#', $path)) {
            throw new RuntimeException('Private key path must be a clean absolute path.');
        }

        clearstatcache(true, $path);
        $stat = @lstat($path);
        if ($stat === false) {
            throw new RuntimeException("Private key file does not exist or cannot be inspected: {$path}");
        }

        $mode = (int) $stat['mode'];
        $fileType = $mode & 0170000;
        if ($fileType === 0120000) {
            throw new RuntimeException("Private key path must not be a symlink: {$path}");
        }
        if ($fileType !== 0100000) {
            throw new RuntimeException("Private key path must be a regular file: {$path}");
        }
        if (! is_readable($path)) {
            throw new RuntimeException("Private key file is not readable: {$path}");
        }

        $perms = $mode & 0777;
        if (($perms & 0077) !== 0) {
            throw new RuntimeException("Private key file permissions are too permissive (require owner-only mode such as 0400): {$path}");
        }

        $ownerPolicy = $expectedOwnerUid;
        if ($ownerPolicy === null && function_exists('config')) {
            $cfgVal = config('encrypt.key_owner_uid');
            if ($cfgVal !== null && $cfgVal !== '') {
                $ownerPolicy = (int) $cfgVal;
            }
        }
        $fileUid = (int) $stat['uid'];
        if ($ownerPolicy !== null) {
            if ($fileUid !== $ownerPolicy) {
                throw new RuntimeException("Private key file owner does not match configured owner UID policy: {$path}");
            }
        } elseif (function_exists('posix_geteuid')) {
            $euid = posix_geteuid();
            if ($fileUid !== $euid && $fileUid !== 0) {
                throw new RuntimeException("Private key file must be owned by the service user or root: {$path}");
            }
        }

        $size = (int) $stat['size'];
        if ($size <= 0 || $size > 4096) {
            throw new RuntimeException("Invalid private key file size at: {$path}");
        }

        $raw = @file_get_contents($path);
        if ($raw === false) {
            throw new RuntimeException("Failed reading private key file: {$path}");
        }
        if (strlen($raw) === $expectedLength) {
            return $raw;
        }

        $trimmed = trim($raw);
        if ($trimmed === '') {
            throw new RuntimeException("Private key file is empty at: {$path}");
        }
        $decoded = base64_decode($trimmed, true);
        if ($decoded === false || base64_encode($decoded) !== $trimmed || strlen($decoded) !== $expectedLength) {
            throw new RuntimeException("Invalid private key format or length at: {$path}");
        }

        return $decoded;
    }

    public function generateEd25519Keypair(): array
    {
        $kp = sodium_crypto_sign_keypair();
        $secret = sodium_crypto_sign_secretkey($kp);
        $public = sodium_crypto_sign_publickey($kp);

        return [
            'private_key_b64' => base64_encode($secret),
            'public_key_b64' => base64_encode($public),
        ];
    }

    public function generateX25519Keypair(): array
    {
        $kp = sodium_crypto_box_keypair();
        $secret = sodium_crypto_box_secretkey($kp);
        $public = sodium_crypto_box_publickey($kp);

        return [
            'private_key_b64' => base64_encode($secret),
            'public_key_b64' => base64_encode($public),
        ];
    }

    /**
     * Sign canonical JSON bytes with Ed25519 and domain separation:
     * signature = Ed25519.Sign(priv, domain || SHA-256(jcsBytes))
     */
    public function signCanonicalJson(string $domain, string $jcsBytes, string $ed25519SecretKey64): string
    {
        $digest = hash('sha256', $jcsBytes, true);
        $message = $domain.$digest;
        $sig = sodium_crypto_sign_detached($message, $ed25519SecretKey64);

        return base64_encode($sig);
    }

    public function verifyCanonicalJson(string $domain, string $jcsBytes, string $sigB64, string $pubKeyB64): bool
    {
        $sig = base64_decode($sigB64, true);
        $pub = base64_decode($pubKeyB64, true);
        if ($sig === false || $pub === false || strlen($sig) !== 64 || strlen($pub) !== 32) {
            return false;
        }

        $digest = hash('sha256', $jcsBytes, true);
        $message = $domain.$digest;

        return sodium_crypto_sign_verify_detached($sig, $message, $pub);
    }

    public function verifyRawSignature(string $message, string $sigB64, string $pubKeyB64): bool
    {
        $sig = base64_decode($sigB64, true);
        $pub = base64_decode($pubKeyB64, true);
        if ($sig === false || $pub === false || strlen($sig) !== 64 || strlen($pub) !== 32) {
            return false;
        }

        return sodium_crypto_sign_verify_detached($sig, $message, $pub);
    }

    /**
     * Seal a 32-byte DEK to a recipient's X25519 public key.
     * Matches spec section 5.1: X25519 + HKDF-SHA256 + AES-256-GCM.
     */
    public function sealDek(string $recipientPubKeyB64, string $dek32, string $infoAad): array
    {
        if (strlen($dek32) !== 32) {
            throw new RuntimeException('DEK must be exactly 32 bytes.');
        }

        $recipientPub = base64_decode($recipientPubKeyB64, true);
        if ($recipientPub === false || strlen($recipientPub) !== 32) {
            throw new RuntimeException('Recipient X25519 public key must be 32 bytes.');
        }

        $ephKp = sodium_crypto_box_keypair();
        $ephPriv = sodium_crypto_box_secretkey($ephKp);
        $ephPub = sodium_crypto_box_publickey($ephKp);

        $shared = sodium_crypto_scalarmult($ephPriv, $recipientPub);
        if (hash_equals(str_repeat("\0", 32), $shared)) {
            sodium_memzero($ephPriv);
            sodium_memzero($shared);
            throw new RuntimeException('Invalid X25519 shared secret.');
        }

        $kekSym = hash_hkdf(
            'sha256',
            $shared,
            32,
            (string) config('encrypt.domains.hkdf_info', 'ENCRYPT-PLATFORM-ENVELOPE-V1'),
            $ephPub.$recipientPub,
        );

        $nonce = random_bytes(12);
        $tag = '';
        $ciphertext = openssl_encrypt(
            $dek32,
            'aes-256-gcm',
            $kekSym,
            OPENSSL_RAW_DATA,
            $nonce,
            $tag,
            $infoAad,
            16,
        );

        sodium_memzero($ephPriv);
        sodium_memzero($shared);
        sodium_memzero($kekSym);

        if ($ciphertext === false || strlen($tag) !== 16) {
            throw new RuntimeException('Failed to seal DEK envelope.');
        }

        return [
            'scheme' => (string) config('encrypt.domains.envelope_scheme', 'X25519-HKDF-SHA256-AES-256-GCM'),
            'ephemeral_pubkey_b64' => base64_encode($ephPub),
            'wrapped_dek_b64' => base64_encode($nonce.$ciphertext.$tag),
        ];
    }

    /**
     * Unwrap a sealed 32-byte DEK envelope using the recipient's X25519 private key.
     */
    public function openDek(
        string $recipientPrivKey32,
        string $recipientPubKey32,
        string $ephemeralPubKeyB64,
        string $wrappedDekB64,
        string $infoAad,
    ): string {
        $ephPub = base64_decode($ephemeralPubKeyB64, true);
        $wrapped = base64_decode($wrappedDekB64, true);

        if ($ephPub === false || strlen($ephPub) !== 32) {
            throw new RuntimeException('Invalid ephemeral X25519 public key.');
        }

        // 12-byte nonce + 32-byte DEK ciphertext + 16-byte GCM tag = 60 bytes.
        if ($wrapped === false || strlen($wrapped) !== 60) {
            throw new RuntimeException('Invalid wrapped DEK envelope length.');
        }

        $shared = sodium_crypto_scalarmult($recipientPrivKey32, $ephPub);
        if (hash_equals(str_repeat("\0", 32), $shared)) {
            sodium_memzero($shared);
            throw new RuntimeException('Invalid X25519 shared secret.');
        }

        $kekSym = hash_hkdf(
            'sha256',
            $shared,
            32,
            (string) config('encrypt.domains.hkdf_info', 'ENCRYPT-PLATFORM-ENVELOPE-V1'),
            $ephPub.$recipientPubKey32,
        );

        $nonce = substr($wrapped, 0, 12);
        $ciphertext = substr($wrapped, 12, 32);
        $tag = substr($wrapped, 44, 16);

        $dek = openssl_decrypt(
            $ciphertext,
            'aes-256-gcm',
            $kekSym,
            OPENSSL_RAW_DATA,
            $nonce,
            $tag,
            $infoAad,
        );

        sodium_memzero($shared);
        sodium_memzero($kekSym);

        if ($dek === false || strlen($dek) !== 32) {
            throw new RuntimeException('Failed to authenticate or decrypt DEK envelope.');
        }

        return $dek;
    }

    public function releaseEnvelopeAad(string $projectId, string $releaseId, string $serverKekId): string
    {
        return "RELEASE-DEK-V1|{$projectId}|{$releaseId}|{$serverKekId}";
    }

    public function leaseEnvelopeAad(
        string $leaseId,
        string $releaseId,
        string $installationId,
        string $expiresAtIso,
    ): string {
        return "LEASE-DEK-V1|{$leaseId}|{$releaseId}|{$installationId}|{$expiresAtIso}";
    }
}
