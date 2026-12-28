<?php

namespace App\Http\Controllers\Api\V1\Runtime;

use App\Models\Challenge;
use App\Models\Deployment;
use App\Models\Installation;
use App\Models\License;
use App\Models\Release;
use App\Services\AuditLogger;
use App\Services\CanonicalJson;
use App\Services\CryptoEnvelopeService;
use App\Services\LeaseService;
use App\Services\LicenseKeyService;
use App\Support\ApiError;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class RuntimeLicensingController
{
    public function __construct(
        private readonly CryptoEnvelopeService $crypto,
        private readonly LicenseKeyService $licenseKeys,
        private readonly LeaseService $leases,
        private readonly AuditLogger $audit,
    ) {}

    public function challenge(Request $request): JsonResponse
    {
        $data = $request->validate([
            'installation_fingerprint' => ['required', 'string', 'max:128'],
            'purpose' => ['required', 'in:activate,renew,heartbeat'],
        ]);

        $ttl = (int) config('encrypt.challenge_ttl_seconds', 120);
        $expiresAt = now()->utc()->addSeconds($ttl);

        $challenge = Challenge::create([
            'nonce_b64' => base64_encode(random_bytes(32)),
            'installation_fingerprint' => $data['installation_fingerprint'],
            'purpose' => $data['purpose'],
            'expires_at' => $expiresAt,
            'created_at' => now()->utc(),
        ]);

        return response()->json([
            'challenge_id' => $challenge->id,
            'nonce_b64' => $challenge->nonce_b64,
            'expires_at' => $expiresAt->format('Y-m-d\TH:i:s\Z'),
            'server_time' => now()->utc()->format('Y-m-d\TH:i:s\Z'),
        ]);
    }

    public function activate(Request $request): JsonResponse
    {
        $data = $request->validate([
            'license_key' => ['required', 'string', 'max:80'],
            'challenge_id' => ['required', 'uuid'],
            'nonce_b64' => ['required', 'string', 'max:64'],
            'installation.hostname' => ['required', 'string', 'max:190'],
            'installation.os' => ['required', 'string', 'max:120'],
            'installation.arch' => ['required', 'string', 'max:32'],
            'installation.auth_pubkey_ed25519_b64' => ['required', 'string', 'max:64'],
            'installation.seal_pubkey_x25519_b64' => ['required', 'string', 'max:64'],
            'installation.runtime_version' => ['required', 'string', 'max:32'],
            'installation.signature_b64' => ['required', 'string', 'max:128'],
            'release.project_id' => ['required', 'uuid'],
            'release.release_id' => ['required', 'uuid'],
            'release.sequence_number' => ['required', 'integer', 'min:1'],
            'release.archive_sha256_hex' => ['required', 'string', 'regex:/^[a-f0-9]{64}$/'],
            'release.ciphertext_sha256_hex' => ['nullable', 'string', 'regex:/^[a-f0-9]{64}$/'],
        ]);

        $authPub = $data['installation']['auth_pubkey_ed25519_b64'];
        $fingerprintHash = hash('sha256', $authPub.'|'.$data['installation']['seal_pubkey_x25519_b64']);
        $fingerprint = 'sha256:'.$fingerprintHash;

        if (! $this->consumeChallenge($data['challenge_id'], $data['nonce_b64'], 'activate', $fingerprint)) {
            return ApiError::make('CHALLENGE_EXPIRED', 'Challenge nonce is invalid, expired, mismatched, or already used.', 401, $request);
        }

        $challengeMsg = config('encrypt.domains.challenge')
            .$data['challenge_id']."\x00"
            .$data['nonce_b64']."\x00"
            .$data['release']['release_id']."\x00"
            .$data['release']['project_id'];

        if (! $this->crypto->verifyRawSignature($challengeMsg, $data['installation']['signature_b64'], $authPub)) {
            return ApiError::make('AUTH_FAILED', 'Invalid installation Ed25519 challenge signature.', 401, $request);
        }

        $providedHash = $this->licenseKeys->hash($data['license_key']);
        $license = License::where('key_hash_sha256', $providedHash)->first();

        if (! $license || ! hash_equals($license->key_hash_sha256, $providedHash) || $license->project_id !== $data['release']['project_id']) {
            return ApiError::make('LICENSE_INVALID', 'License key is invalid for this project.', 403, $request);
        }

        if ($error = $this->checkLicenseEligibility($license, $request)) {
            return $error;
        }

        $release = Release::with('releaseKey')
            ->where('id', $data['release']['release_id'])
            ->where('project_id', $license->project_id)
            ->first();

        if ($error = $this->checkReleaseEligibility(
            $license,
            $release,
            (int) $data['release']['sequence_number'],
            $data['release']['archive_sha256_hex'],
            $data['release']['ciphertext_sha256_hex'] ?? null,
            $request,
        )) {
            return $error;
        }

        $installation = DB::transaction(function () use ($license, $data, $fingerprintHash, $request) {
            $lockedLicense = License::where('id', $license->id)->lockForUpdate()->first();

            $existing = Installation::where('license_id', $lockedLicense->id)
                ->where('fingerprint_hash', $fingerprintHash)
                ->first();

            if ($existing) {
                if ($existing->status === 'revoked') {
                    return 'REVOKED';
                }

                $existing->update([
                    'hostname' => $data['installation']['hostname'],
                    'os_info' => $data['installation']['os'],
                    'arch' => $data['installation']['arch'],
                    'runtime_version' => $data['installation']['runtime_version'],
                    'last_ip' => $request->ip(),
                    'last_seen_at' => now()->utc(),
                ]);

                return $existing;
            }

            $activeCount = Installation::where('license_id', $lockedLicense->id)
                ->where('status', 'active')
                ->count();

            if ($activeCount >= $lockedLicense->max_installations) {
                return 'LIMIT_REACHED';
            }

            return Installation::create([
                'license_id' => $lockedLicense->id,
                'hostname' => $data['installation']['hostname'],
                'os_info' => $data['installation']['os'],
                'arch' => $data['installation']['arch'],
                'fingerprint_hash' => $fingerprintHash,
                'auth_pubkey_ed25519_b64' => $data['installation']['auth_pubkey_ed25519_b64'],
                'seal_pubkey_x25519_b64' => $data['installation']['seal_pubkey_x25519_b64'],
                'runtime_version' => $data['installation']['runtime_version'],
                'status' => 'active',
                'last_ip' => $request->ip(),
                'last_seen_at' => now()->utc(),
                'created_at' => now()->utc(),
            ]);
        });

        if ($installation === 'REVOKED') {
            return ApiError::make('INSTALLATION_REVOKED', 'This installation has been revoked.', 403, $request);
        }

        if ($installation === 'LIMIT_REACHED') {
            return ApiError::make('INSTALLATION_LIMIT_REACHED', 'Maximum active installations reached for this license.', 403, $request);
        }

        try {
            $signedLease = $this->leases->issue($license, $installation, $release);
        } catch (\Throwable $e) {
            $this->audit->record('runtime', $installation->id, 'lease.issue_failed', 'release', $release->id, [
                'reason' => 'key_custody_error',
            ], $request);

            return ApiError::make('KEY_CUSTODY_ERROR', 'Unable to issue decryption lease.', 500, $request);
        }

        $this->audit->record('runtime', $installation->id, 'installation.activated', 'license', $license->id, [
            'installation_id' => $installation->id,
            'release_id' => $release->id,
            'lease_id' => $signedLease['lease']['lease_id'],
        ], $request);

        return response()->json($signedLease);
    }

    public function renew(Request $request): JsonResponse
    {
        $data = $request->validate([
            'installation_id' => ['required', 'uuid'],
            'challenge_id' => ['required', 'uuid'],
            'nonce_b64' => ['required', 'string', 'max:64'],
            'signature_b64' => ['required', 'string', 'max:128'],
            'release.project_id' => ['required', 'uuid'],
            'release.release_id' => ['required', 'uuid'],
            'release.sequence_number' => ['required', 'integer', 'min:1'],
            'release.archive_sha256_hex' => ['required', 'string', 'regex:/^[a-f0-9]{64}$/'],
            'release.ciphertext_sha256_hex' => ['nullable', 'string', 'regex:/^[a-f0-9]{64}$/'],
        ]);

        $installation = Installation::with('license')->find($data['installation_id']);
        if (! $installation) {
            return ApiError::make('NOT_FOUND', 'Installation not found.', 404, $request);
        }

        $fingerprint = 'sha256:'.hash('sha256', $installation->auth_pubkey_ed25519_b64.'|'.$installation->seal_pubkey_x25519_b64);
        if (! $this->consumeChallenge($data['challenge_id'], $data['nonce_b64'], 'renew', $fingerprint)) {
            return ApiError::make('CHALLENGE_EXPIRED', 'Challenge nonce is invalid, expired, mismatched, or already used.', 401, $request);
        }

        $challengeMsg = config('encrypt.domains.challenge')
            .$data['challenge_id']."\x00"
            .$data['nonce_b64']."\x00"
            .$data['release']['release_id']."\x00"
            .$data['release']['project_id'];

        if (! $this->crypto->verifyRawSignature($challengeMsg, $data['signature_b64'], $installation->auth_pubkey_ed25519_b64)) {
            return ApiError::make('AUTH_FAILED', 'Invalid installation Ed25519 challenge signature.', 401, $request);
        }

        if ($installation->status === 'revoked') {
            return ApiError::make('INSTALLATION_REVOKED', 'This installation has been revoked.', 403, $request);
        }

        $license = $installation->license;
        if (! $license || $license->project_id !== $data['release']['project_id']) {
            return ApiError::make('LICENSE_INVALID', 'License mismatch for installation.', 403, $request);
        }

        if ($error = $this->checkLicenseEligibility($license, $request)) {
            return $error;
        }

        $release = Release::with('releaseKey')
            ->where('id', $data['release']['release_id'])
            ->where('project_id', $license->project_id)
            ->first();

        if ($error = $this->checkReleaseEligibility(
            $license,
            $release,
            (int) $data['release']['sequence_number'],
            $data['release']['archive_sha256_hex'],
            $data['release']['ciphertext_sha256_hex'] ?? null,
            $request,
        )) {
            return $error;
        }

        $installation->update([
            'last_ip' => $request->ip(),
            'last_seen_at' => now()->utc(),
        ]);

        try {
            $signedLease = $this->leases->issue($license, $installation, $release);
        } catch (\Throwable) {
            return ApiError::make('KEY_CUSTODY_ERROR', 'Unable to renew decryption lease.', 500, $request);
        }

        $this->audit->record('runtime', $installation->id, 'lease.renewed', 'license', $license->id, [
            'installation_id' => $installation->id,
            'release_id' => $release->id,
            'lease_id' => $signedLease['lease']['lease_id'],
        ], $request);

        return response()->json($signedLease);
    }

    public function heartbeat(Request $request): JsonResponse
    {
        $data = $request->validate([
            'installation_id' => ['required', 'uuid'],
            'release_id' => ['required', 'uuid'],
            'challenge_id' => ['required', 'uuid'],
            'nonce_b64' => ['required', 'string', 'max:64'],
            'signature_b64' => ['required', 'string', 'max:128'],
            'state' => ['required', 'in:starting,running,degraded,stopping,stopped'],
            'uptime_seconds' => ['required', 'integer', 'min:0'],
            'listen_addr' => ['nullable', 'string', 'max:64'],
            'error_code' => ['nullable', 'string', 'max:64'],
        ]);

        $installation = Installation::with('license')->find($data['installation_id']);
        if (! $installation) {
            return ApiError::make('NOT_FOUND', 'Installation not found.', 404, $request);
        }

        $fingerprint = 'sha256:'.hash('sha256', $installation->auth_pubkey_ed25519_b64.'|'.$installation->seal_pubkey_x25519_b64);
        if (! $this->consumeChallenge($data['challenge_id'], $data['nonce_b64'], 'heartbeat', $fingerprint)) {
            return ApiError::make('CHALLENGE_EXPIRED', 'Challenge nonce is invalid, expired, mismatched, or already used.', 401, $request);
        }

        $listenAddr = $data['listen_addr'] ?? '127.0.0.1:18080';
        $errorCode = $data['error_code'] ?? '';
        $heartbeatPayload = [
            'challenge_id' => $data['challenge_id'],
            'error_code' => $errorCode,
            'installation_id' => $data['installation_id'],
            'listen_addr' => $listenAddr,
            'nonce_b64' => $data['nonce_b64'],
            'project_id' => $installation->license->project_id,
            'release_id' => $data['release_id'],
            'state' => $data['state'],
            'uptime_seconds' => (int) $data['uptime_seconds'],
        ];
        $jcs = CanonicalJson::encode($heartbeatPayload);

        if (! $this->crypto->verifyCanonicalJson((string) config('encrypt.domains.heartbeat'), $jcs, $data['signature_b64'], $installation->auth_pubkey_ed25519_b64)) {
            return ApiError::make('AUTH_FAILED', 'Invalid heartbeat signature.', 401, $request);
        }

        $installation->update([
            'last_ip' => $request->ip(),
            'last_seen_at' => now()->utc(),
        ]);

        $license = $installation->license;
        $revoked = $installation->status === 'revoked'
            || in_array($license->status, ['revoked', 'suspended'], true)
            || $license->isExpired()
            || Release::where('id', $data['release_id'])->where('status', 'revoked')->exists();

        $deployment = Deployment::firstOrNew(['installation_id' => $installation->id]);
        $deployment->fill([
            'release_id' => $data['release_id'],
            'state' => $revoked ? 'revoked' : $data['state'],
            'listen_addr' => $listenAddr,
            'uptime_seconds' => (int) $data['uptime_seconds'],
            'last_heartbeat_at' => now()->utc(),
            'last_error_code' => $errorCode !== '' ? $errorCode : null,
        ])->save();

        return response()->json([
            'action' => $revoked ? 'stop_revoke' : 'continue',
            'server_time' => now()->utc()->format('Y-m-d\TH:i:s\Z'),
        ]);
    }

    private function consumeChallenge(string $id, string $nonceB64, string $purpose, string $installationFingerprint): bool
    {
        $updated = Challenge::where('id', $id)
            ->where('nonce_b64', $nonceB64)
            ->where('purpose', $purpose)
            ->where('installation_fingerprint', $installationFingerprint)
            ->whereNull('consumed_at')
            ->where('expires_at', '>', now()->utc())
            ->update(['consumed_at' => now()->utc()]);

        return $updated === 1;
    }

    private function checkLicenseEligibility(License $license, Request $request): ?JsonResponse
    {
        if ($license->status === 'revoked') {
            return ApiError::make('LICENSE_REVOKED', 'This license has been permanently revoked.', 403, $request);
        }

        if ($license->status === 'suspended') {
            return ApiError::make('LICENSE_SUSPENDED', 'This license is currently suspended.', 403, $request);
        }

        if ($license->status === 'expired' || $license->isExpired()) {
            return ApiError::make('LICENSE_EXPIRED', 'This license has expired.', 403, $request);
        }

        return null;
    }

    private function checkReleaseEligibility(
        License $license,
        ?Release $release,
        int $seq,
        string $archiveSha256Hex,
        ?string $ciphertextSha256Hex,
        Request $request,
    ): ?JsonResponse {
        if (! $release) {
            return ApiError::make('NOT_FOUND', 'Release not registered for this project.', 404, $request);
        }

        if ($release->status === 'revoked') {
            return ApiError::make('RELEASE_REVOKED', 'This release has been revoked.', 403, $request);
        }

        if ($release->sequence_number < $license->min_sequence_number || $seq < $license->min_sequence_number) {
            return ApiError::make('RELEASE_DOWNGRADE_BLOCKED', 'This license requires a newer release sequence number.', 403, $request);
        }

        if (! hash_equals(strtolower($release->archive_sha256_hex), strtolower($archiveSha256Hex))) {
            return ApiError::make('ARTIFACT_DIGEST_MISMATCH', 'Artifact archive SHA-256 does not match the registered release.', 403, $request);
        }

        $manifestData = json_decode($release->manifest_json, true);
        $registeredCiphertextHash = is_array($manifestData) ? ($manifestData['payload']['ciphertext_sha256_hex'] ?? null) : null;
        if (is_string($registeredCiphertextHash) && $registeredCiphertextHash !== '' && $ciphertextSha256Hex !== null && $ciphertextSha256Hex !== '') {
            if (! hash_equals(strtolower($registeredCiphertextHash), strtolower($ciphertextSha256Hex))) {
                return ApiError::make('ARTIFACT_DIGEST_MISMATCH', 'Artifact ciphertext SHA-256 does not match the registered release.', 403, $request);
            }
        }

        return null;
    }
}
