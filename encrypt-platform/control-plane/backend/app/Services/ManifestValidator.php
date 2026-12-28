<?php

namespace App\Services;

use stdClass;

/**
 * Strict validator matching artifact-spec/v1/manifest.schema.json.
 *
 * Requires JSON decoded with associative=false (stdClass for JSON objects,
 * PHP list arrays for JSON arrays) so empty `{}` and empty `[]` are never
 * confused during validation.
 */
final class ManifestValidator
{
    private const UUID_REGEX = '/^[0-9a-fA-F]{8}-[0-9a-fA-F]{4}-[1-5][0-9a-fA-F]{3}-[89abAB][0-9a-fA-F]{3}-[0-9a-fA-F]{12}$/';
    private const SLUG_REGEX = '/^[a-z0-9][a-z0-9-]{1,62}$/';
    private const SEMVER_REGEX = '/^[0-9]+\.[0-9]+\.[0-9]+(-[0-9A-Za-z.-]+)?$/';
    private const SHA256_REGEX = '/^[a-f0-9]{64}$/';
    private const PHP_VERSION_REGEX = '/^[0-9]+\.[0-9]+$/';
    private const DATETIME_REGEX = '/^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d+)?(Z|[+-]\d{2}:\d{2})$/';

    private const TOP_LEVEL_REQUIRED = [
        'spec_version',
        'release_id',
        'project_id',
        'project_slug',
        'release_version',
        'sequence_number',
        'created_at',
        'app',
        'payload',
        'encryption',
        'envelope',
        'signing',
    ];

    private const TOP_LEVEL_ALLOWED = [
        'spec_version',
        'release_id',
        'project_id',
        'project_slug',
        'release_version',
        'sequence_number',
        'created_at',
        'app',
        'payload',
        'encryption',
        'envelope',
        'signing',
        'metadata',
    ];

    /**
     * Validate a manifest decoded via json_decode($raw, associative: false).
     *
     * @return list<string> Validation error messages (empty when valid)
     */
    public function validate(mixed $manifest): array
    {
        $errors = [];

        if (! ($manifest instanceof stdClass)) {
            return ['manifest must be a JSON object.'];
        }

        $props = get_object_vars($manifest);
        $this->checkKeys($props, self::TOP_LEVEL_REQUIRED, self::TOP_LEVEL_ALLOWED, 'manifest', $errors);

        if (($props['spec_version'] ?? null) !== '1.0') {
            $errors[] = 'manifest.spec_version must equal "1.0".';
        }
        $this->checkRegex($props, 'release_id', self::UUID_REGEX, 'manifest', 'a valid UUID', $errors);
        $this->checkRegex($props, 'project_id', self::UUID_REGEX, 'manifest', 'a valid UUID', $errors);
        $this->checkRegex($props, 'project_slug', self::SLUG_REGEX, 'manifest', 'a valid slug', $errors);
        $this->checkRegex($props, 'release_version', self::SEMVER_REGEX, 'manifest', 'a valid SemVer version', $errors);

        if (! isset($props['sequence_number']) || ! is_int($props['sequence_number']) || $props['sequence_number'] < 1) {
            $errors[] = 'manifest.sequence_number must be an integer >= 1.';
        }

        if (! isset($props['created_at']) || ! is_string($props['created_at']) || ! preg_match(self::DATETIME_REGEX, $props['created_at']) || strtotime($props['created_at']) === false) {
            $errors[] = 'manifest.created_at must be a valid ISO-8601 date-time string.';
        }

        $this->validateApp($props['app'] ?? null, $errors);
        $this->validatePayload($props['payload'] ?? null, $errors);
        $this->validateEncryption($props['encryption'] ?? null, $errors);
        $this->validateEnvelope($props['envelope'] ?? null, $errors);
        $this->validateSigning($props['signing'] ?? null, $errors);

        if (property_exists($manifest, 'metadata')) {
            $this->validateMetadata($manifest->metadata, $errors);
        }

        return $errors;
    }

    /**
     * @param  list<string>  $errors
     */
    private function validateApp(mixed $app, array &$errors): void
    {
        if (! ($app instanceof stdClass)) {
            $errors[] = 'manifest.app must be a JSON object.';

            return;
        }

        $props = get_object_vars($app);
        $required = ['type', 'php_version', 'document_root', 'healthcheck_path', 'recommended_tmpfs_mb', 'persistent_paths'];
        $allowed = [...$required, 'framework_version', 'requires_queue_worker', 'requires_scheduler', 'listen_port'];
        $this->checkKeys($props, $required, $allowed, 'manifest.app', $errors);

        if (($props['type'] ?? null) !== 'laravel') {
            $errors[] = 'manifest.app.type must equal "laravel".';
        }
        $this->checkRegex($props, 'php_version', self::PHP_VERSION_REGEX, 'manifest.app', 'MAJOR.MINOR', $errors);

        foreach (['document_root', 'healthcheck_path'] as $strField) {
            if (! isset($props[$strField]) || ! is_string($props[$strField]) || $props[$strField] === '') {
                $errors[] = "manifest.app.{$strField} must be a non-empty string.";
            }
        }
        if (property_exists($app, 'framework_version') && ! is_string($app->framework_version)) {
            $errors[] = 'manifest.app.framework_version must be a string.';
        }
        if (! isset($props['recommended_tmpfs_mb']) || ! is_int($props['recommended_tmpfs_mb']) || $props['recommended_tmpfs_mb'] < 64 || $props['recommended_tmpfs_mb'] > 4096) {
            $errors[] = 'manifest.app.recommended_tmpfs_mb must be an integer between 64 and 4096.';
        }
        if (! isset($props['persistent_paths']) || ! is_array($props['persistent_paths']) || ! array_is_list($props['persistent_paths']) || count($props['persistent_paths']) < 1) {
            $errors[] = 'manifest.app.persistent_paths must be a non-empty array of strings.';
        } else {
            foreach ($props['persistent_paths'] as $idx => $path) {
                if (! is_string($path) || $path === '') {
                    $errors[] = "manifest.app.persistent_paths[{$idx}] must be a non-empty string.";
                }
            }
        }
        foreach (['requires_queue_worker', 'requires_scheduler'] as $boolField) {
            if (property_exists($app, $boolField) && ! is_bool($app->{$boolField})) {
                $errors[] = "manifest.app.{$boolField} must be a boolean.";
            }
        }
        if (property_exists($app, 'listen_port') && $app->listen_port !== 18080) {
            $errors[] = 'manifest.app.listen_port must equal 18080 in spec v1.';
        }
    }

    /**
     * @param  list<string>  $errors
     */
    private function validatePayload(mixed $payload, array &$errors): void
    {
        if (! ($payload instanceof stdClass)) {
            $errors[] = 'manifest.payload must be a JSON object.';

            return;
        }

        $props = get_object_vars($payload);
        $required = ['archive_format', 'compression', 'archive_size_bytes', 'archive_sha256_hex', 'file_count', 'uncompressed_size_bytes'];
        $allowed = [...$required, 'ciphertext_sha256_hex'];
        $this->checkKeys($props, $required, $allowed, 'manifest.payload', $errors);

        if (($props['archive_format'] ?? null) !== 'tar') {
            $errors[] = 'manifest.payload.archive_format must equal "tar".';
        }
        if (! in_array($props['compression'] ?? null, ['zstd', 'gzip'], true)) {
            $errors[] = 'manifest.payload.compression must be "zstd" or "gzip".';
        }
        foreach (['archive_size_bytes', 'file_count', 'uncompressed_size_bytes'] as $intField) {
            if (! isset($props[$intField]) || ! is_int($props[$intField]) || $props[$intField] < 1) {
                $errors[] = "manifest.payload.{$intField} must be an integer >= 1.";
            }
        }
        $this->checkRegex($props, 'archive_sha256_hex', self::SHA256_REGEX, 'manifest.payload', 'a 64-character lowercase SHA-256 hex digest', $errors);
        if (property_exists($payload, 'ciphertext_sha256_hex')) {
            $this->checkRegex($props, 'ciphertext_sha256_hex', self::SHA256_REGEX, 'manifest.payload', 'a 64-character lowercase SHA-256 hex digest', $errors);
        }
    }

    /**
     * @param  list<string>  $errors
     */
    private function validateEncryption(mixed $enc, array &$errors): void
    {
        if (! ($enc instanceof stdClass)) {
            $errors[] = 'manifest.encryption must be a JSON object.';

            return;
        }

        $props = get_object_vars($enc);
        $required = ['algorithm', 'chunk_size_bytes', 'total_chunks', 'nonce_prefix_b64', 'aad_version'];
        $this->checkKeys($props, $required, $required, 'manifest.encryption', $errors);

        if (($props['algorithm'] ?? null) !== 'AES-256-GCM') {
            $errors[] = 'manifest.encryption.algorithm must equal "AES-256-GCM".';
        }
        if (! isset($props['chunk_size_bytes']) || ! is_int($props['chunk_size_bytes']) || $props['chunk_size_bytes'] < 65536 || $props['chunk_size_bytes'] > 16777216) {
            $errors[] = 'manifest.encryption.chunk_size_bytes must be an integer between 65536 and 16777216.';
        }
        if (! isset($props['total_chunks']) || ! is_int($props['total_chunks']) || $props['total_chunks'] < 1) {
            $errors[] = 'manifest.encryption.total_chunks must be an integer >= 1.';
        }
        $this->checkBase64Length($props['nonce_prefix_b64'] ?? null, 8, 8, 'manifest.encryption.nonce_prefix_b64', $errors);
        if (($props['aad_version'] ?? null) !== 1) {
            $errors[] = 'manifest.encryption.aad_version must equal 1.';
        }
    }

    /**
     * @param  list<string>  $errors
     */
    private function validateEnvelope(mixed $env, array &$errors): void
    {
        if (! ($env instanceof stdClass)) {
            $errors[] = 'manifest.envelope must be a JSON object.';

            return;
        }

        $props = get_object_vars($env);
        $required = ['scheme', 'server_kek_id', 'ephemeral_pubkey_b64', 'wrapped_dek_b64'];
        $allowed = [...$required, 'recovery'];
        $this->checkKeys($props, $required, $allowed, 'manifest.envelope', $errors);

        if (($props['scheme'] ?? null) !== 'X25519-HKDF-SHA256-AES-256-GCM') {
            $errors[] = 'manifest.envelope.scheme must equal "X25519-HKDF-SHA256-AES-256-GCM".';
        }
        $this->checkStringRange($props['server_kek_id'] ?? null, 1, 64, 'manifest.envelope.server_kek_id', $errors);
        $this->checkBase64Length($props['ephemeral_pubkey_b64'] ?? null, 32, 32, 'manifest.envelope.ephemeral_pubkey_b64', $errors);
        // 12-byte nonce + 32-byte DEK + 16-byte GCM tag = 60 bytes (schema accepts 80..128 base64 chars -> 60..96 raw bytes).
        $this->checkBase64Length($props['wrapped_dek_b64'] ?? null, 60, 96, 'manifest.envelope.wrapped_dek_b64', $errors);

        if (property_exists($env, 'recovery')) {
            $rec = $env->recovery;
            if (! ($rec instanceof stdClass)) {
                $errors[] = 'manifest.envelope.recovery must be a JSON object.';

                return;
            }
            $recProps = get_object_vars($rec);
            $recReq = ['recovery_kek_id', 'ephemeral_pubkey_b64', 'wrapped_dek_b64'];
            $this->checkKeys($recProps, $recReq, $recReq, 'manifest.envelope.recovery', $errors);
            $this->checkStringRange($recProps['recovery_kek_id'] ?? null, 1, 64, 'manifest.envelope.recovery.recovery_kek_id', $errors);
            $this->checkBase64Length($recProps['ephemeral_pubkey_b64'] ?? null, 32, 32, 'manifest.envelope.recovery.ephemeral_pubkey_b64', $errors);
            $this->checkBase64Length($recProps['wrapped_dek_b64'] ?? null, 60, 96, 'manifest.envelope.recovery.wrapped_dek_b64', $errors);
        }
    }

    /**
     * @param  list<string>  $errors
     */
    private function validateSigning(mixed $signing, array &$errors): void
    {
        if (! ($signing instanceof stdClass)) {
            $errors[] = 'manifest.signing must be a JSON object.';

            return;
        }

        $props = get_object_vars($signing);
        $required = ['algorithm', 'signing_key_id'];
        $this->checkKeys($props, $required, $required, 'manifest.signing', $errors);

        if (($props['algorithm'] ?? null) !== 'Ed25519') {
            $errors[] = 'manifest.signing.algorithm must equal "Ed25519".';
        }
        $this->checkStringRange($props['signing_key_id'] ?? null, 1, 64, 'manifest.signing.signing_key_id', $errors);
    }

    /**
     * @param  list<string>  $errors
     */
    private function validateMetadata(mixed $metadata, array &$errors): void
    {
        if (! ($metadata instanceof stdClass)) {
            $errors[] = 'manifest.metadata must be a JSON object.';

            return;
        }
        if (property_exists($metadata, 'builder_version') && ! is_string($metadata->builder_version)) {
            $errors[] = 'manifest.metadata.builder_version must be a string.';
        }
        if (property_exists($metadata, 'target_arch') && ! is_string($metadata->target_arch)) {
            $errors[] = 'manifest.metadata.target_arch must be a string.';
        }
        if (property_exists($metadata, 'notes') && (! is_string($metadata->notes) || strlen($metadata->notes) > 1000)) {
            $errors[] = 'manifest.metadata.notes must be a string of at most 1000 characters.';
        }
        if (property_exists($metadata, 'allow_secrets') && ! is_bool($metadata->allow_secrets)) {
            $errors[] = 'manifest.metadata.allow_secrets must be a boolean.';
        }
        if (property_exists($metadata, 'security_warnings')) {
            if (! is_array($metadata->security_warnings) || ! array_is_list($metadata->security_warnings)) {
                $errors[] = 'manifest.metadata.security_warnings must be an array of strings.';
            } else {
                foreach ($metadata->security_warnings as $idx => $warning) {
                    if (! is_string($warning) || $warning === '') {
                        $errors[] = "manifest.metadata.security_warnings[{$idx}] must be a non-empty string.";
                    }
                }
            }
        }
    }

    /**
     * @param  array<string, mixed>  $obj
     * @param  list<string>  $required
     * @param  list<string>  $allowed
     * @param  list<string>  $errors
     */
    private function checkKeys(array $obj, array $required, array $allowed, string $prefix, array &$errors): void
    {
        foreach ($required as $key) {
            if (! array_key_exists($key, $obj)) {
                $errors[] = "{$prefix} is missing required field \"{$key}\".";
            }
        }
        foreach (array_keys($obj) as $key) {
            if (! in_array((string) $key, $allowed, true)) {
                $errors[] = "{$prefix} contains unexpected field \"{$key}\".";
            }
        }
    }

    /**
     * @param  array<string, mixed>  $obj
     * @param  list<string>  $errors
     */
    private function checkRegex(array $obj, string $field, string $pattern, string $prefix, string $desc, array &$errors): void
    {
        if (! isset($obj[$field]) || ! is_string($obj[$field]) || ! preg_match($pattern, $obj[$field])) {
            $errors[] = "{$prefix}.{$field} must be {$desc}.";
        }
    }

    /**
     * @param  list<string>  $errors
     */
    private function checkStringRange(mixed $value, int $min, int $max, string $path, array &$errors): void
    {
        if (! is_string($value) || strlen($value) < $min || strlen($value) > $max) {
            $errors[] = "{$path} must be a string between {$min} and {$max} characters.";
        }
    }

    /**
     * @param  list<string>  $errors
     */
    private function checkBase64Length(mixed $value, int $minBytes, int $maxBytes, string $path, array &$errors): void
    {
        if (! is_string($value) || $value === '') {
            $errors[] = "{$path} must be a valid base64 string.";

            return;
        }
        $decoded = base64_decode($value, true);
        if ($decoded === false || base64_encode($decoded) !== $value) {
            $errors[] = "{$path} must be valid canonical base64.";

            return;
        }
        $len = strlen($decoded);
        if ($len < $minBytes || $len > $maxBytes) {
            $errors[] = "{$path} must decode to {$minBytes}..{$maxBytes} bytes (got {$len}).";
        }
    }
}
