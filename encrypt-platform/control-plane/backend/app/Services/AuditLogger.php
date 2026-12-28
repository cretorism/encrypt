<?php

namespace App\Services;

use App\Models\AuditLog;
use Illuminate\Http\Request;

class AuditLogger
{
    private const REDACTED_KEYS = [
        'password',
        'password_confirmation',
        'license_key',
        'token',
        'authorization',
        'dek',
        'wrapped_dek_b64',
        'ephemeral_pubkey_b64',
        'private_key',
        'private_key_b64',
    ];

    public function record(
        string $actorType,
        ?string $actorId,
        string $action,
        string $resourceType,
        ?string $resourceId,
        array $metadata = [],
        ?Request $request = null,
    ): AuditLog {
        $sanitized = $this->sanitize($metadata);

        return AuditLog::create([
            'actor_type' => $actorType,
            'actor_id' => $actorId,
            'action' => $action,
            'resource_type' => $resourceType,
            'resource_id' => $resourceId,
            'ip_address' => $request?->ip(),
            'metadata_json' => json_encode($sanitized, JSON_UNESCAPED_SLASHES) ?: '{}',
            'created_at' => now(),
        ]);
    }

    private function sanitize(array $data): array
    {
        $clean = [];
        foreach ($data as $key => $value) {
            if (is_string($key) && in_array(strtolower($key), self::REDACTED_KEYS, true)) {
                $clean[$key] = '[REDACTED]';
                continue;
            }
            $clean[$key] = is_array($value) ? $this->sanitize($value) : $value;
        }

        return $clean;
    }
}
