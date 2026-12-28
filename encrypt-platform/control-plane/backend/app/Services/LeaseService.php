<?php

namespace App\Services;

use App\Models\Installation;
use App\Models\Lease;
use App\Models\License;
use App\Models\Release;
use App\Models\SigningKey;
use Illuminate\Support\Facades\DB;
use Illuminate\Support\Str;
use RuntimeException;

class LeaseService
{
    public function __construct(
        private readonly CryptoEnvelopeService $crypto,
    ) {}

    /**
     * Re-wraps the release DEK to the installation's X25519 key, signs a new
     * lease document with the active licensing Ed25519 key, and stores the lease record.
     */
    public function issue(License $license, Installation $installation, Release $release): array
    {
        $releaseKey = $release->releaseKey;
        if (! $releaseKey) {
            throw new RuntimeException('Release key envelope is missing.');
        }

        $serverKekRecord = SigningKey::where('key_id', $releaseKey->server_kek_id)
            ->where('purpose', 'server_kek')
            ->first();
        if (! $serverKekRecord) {
            throw new RuntimeException('Server KEK public key metadata not found.');
        }

        $licensingKeyId = (string) config('encrypt.licensing_key_id');
        if ($licensingKeyId === '') {
            throw new RuntimeException('ENCRYPT_LICENSING_KEY_ID is not configured.');
        }

        $serverKekPrivPath = (string) config('encrypt.server_kek_private_key_path');
        $licensingPrivPath = (string) config('encrypt.licensing_private_key_path');

        $serverKekPriv = $this->crypto->loadPrivateKey($serverKekPrivPath, 32);
        $serverKekPub = base64_decode($serverKekRecord->public_key_b64, true);
        if ($serverKekPub === false || strlen($serverKekPub) !== 32) {
            sodium_memzero($serverKekPriv);
            throw new RuntimeException('Invalid Server KEK public key.');
        }

        $licensingPriv = $this->crypto->loadPrivateKey($licensingPrivPath, 64);

        $leaseId = (string) Str::uuid();
        $issuedAt = now()->utc();
        $ttl = max(300, (int) ($license->lease_ttl_seconds ?: config('encrypt.default_lease_ttl_seconds', 1209600)));
        $grace = max(0, (int) ($license->grace_period_seconds ?? config('encrypt.default_grace_period_seconds', 86400)));
        $ratio = (float) config('encrypt.renew_threshold_ratio', 0.5);

        $renewAfter = $issuedAt->copy()->addSeconds((int) floor($ttl * $ratio));
        $expiresAt = $issuedAt->copy()->addSeconds($ttl);

        // Cap lease expiry at the license's own hard expiry if one is set.
        if ($license->expires_at !== null && $expiresAt->gt($license->expires_at)) {
            $expiresAt = $license->expires_at->copy()->utc();
            if ($renewAfter->gt($expiresAt)) {
                $renewAfter = $issuedAt->copy()->addSeconds(max(60, (int) floor($issuedAt->diffInSeconds($expiresAt) * $ratio)));
            }
        }

        $issuedAtIso = $issuedAt->format('Y-m-d\TH:i:s\Z');
        $renewAfterIso = $renewAfter->format('Y-m-d\TH:i:s\Z');
        $expiresAtIso = $expiresAt->format('Y-m-d\TH:i:s\Z');

        $releaseAad = $this->crypto->releaseEnvelopeAad(
            $release->project_id,
            $release->id,
            $releaseKey->server_kek_id,
        );
        $leaseAad = $this->crypto->leaseEnvelopeAad(
            $leaseId,
            $release->id,
            $installation->id,
            $expiresAtIso,
        );

        $dek = '';
        try {
            $dek = $this->crypto->openDek(
                $serverKekPriv,
                $serverKekPub,
                $releaseKey->ephemeral_pubkey_b64,
                $releaseKey->wrapped_dek_b64,
                $releaseAad,
            );

            $clientEnvelope = $this->crypto->sealDek(
                $installation->seal_pubkey_x25519_b64,
                $dek,
                $leaseAad,
            );
        } finally {
            sodium_memzero($serverKekPriv);
            if ($dek !== '') {
                sodium_memzero($dek);
            }
        }

        $leaseDocument = [
            'lease_id' => $leaseId,
            'license_id' => $license->id,
            'project_id' => $license->project_id,
            'release_id' => $release->id,
            'installation_id' => $installation->id,
            'issued_at' => $issuedAtIso,
            'renew_after' => $renewAfterIso,
            'expires_at' => $expiresAtIso,
            'grace_period_seconds' => $grace,
            'max_instances' => 1,
            'features' => $license->features(),
            'envelope' => $clientEnvelope,
            'signing_key_id' => $licensingKeyId,
        ];

        try {
            $jcs = CanonicalJson::encode($leaseDocument);
            $signatureB64 = $this->crypto->signCanonicalJson(
                (string) config('encrypt.domains.lease'),
                $jcs,
                $licensingPriv,
            );
        } finally {
            sodium_memzero($licensingPriv);
        }

        DB::transaction(function () use ($leaseId, $license, $installation, $release, $issuedAt, $renewAfter, $expiresAt, $grace, $licensingKeyId, $signatureB64) {
            Lease::where('installation_id', $installation->id)
                ->where('status', 'active')
                ->update(['status' => 'superseded']);

            Lease::create([
                'id' => $leaseId,
                'license_id' => $license->id,
                'installation_id' => $installation->id,
                'release_id' => $release->id,
                'issued_at' => $issuedAt,
                'renew_after' => $renewAfter,
                'expires_at' => $expiresAt,
                'grace_period_seconds' => $grace,
                'signing_key_id' => $licensingKeyId,
                'signature_b64' => $signatureB64,
                'status' => 'active',
                'created_at' => now()->utc(),
            ]);
        });

        return [
            'installation_id' => $installation->id,
            'lease' => $leaseDocument,
            'signature_b64' => $signatureB64,
            'server_time' => $issuedAtIso,
        ];
    }
}
