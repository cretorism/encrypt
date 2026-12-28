<?php

namespace App\Http\Controllers\Api\V1\Dev;

use App\Models\Project;
use App\Models\Release;
use App\Models\ReleaseKey;
use App\Models\SigningKey;
use App\Services\AuditLogger;
use App\Services\CanonicalJson;
use App\Services\CryptoEnvelopeService;
use App\Support\ApiError;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class DevReleaseController
{
    public function __construct(
        private readonly CryptoEnvelopeService $crypto,
        private readonly AuditLogger $audit,
    ) {}

    public function projects(): JsonResponse
    {
        return response()->json([
            'data' => Project::where('status', 'active')
                ->orderBy('slug')
                ->get(['id', 'slug', 'name', 'default_php_version', 'default_tmpfs_mb']),
        ]);
    }

    public function nextSequence(Request $request, string $slug): JsonResponse
    {
        $project = Project::where('slug', $slug)->where('status', 'active')->first();
        if (! $project) {
            return ApiError::make('NOT_FOUND', 'Project not found.', 404, $request);
        }

        $maxSeq = (int) Release::where('project_id', $project->id)->max('sequence_number');

        return response()->json([
            'project_id' => $project->id,
            'project_slug' => $project->slug,
            'next_sequence_number' => $maxSeq + 1,
        ]);
    }

    public function serverKek(Request $request): JsonResponse
    {
        $configuredId = (string) config('encrypt.server_kek_id');
        $query = SigningKey::where('purpose', 'server_kek')->where('status', 'active');
        $kek = $configuredId !== '' ? $query->where('key_id', $configuredId)->first() : $query->latest('created_at')->first();

        if (! $kek) {
            return ApiError::make('KEY_CUSTODY_ERROR', 'No active Server X25519 KEK is registered.', 503, $request);
        }

        return response()->json([
            'server_kek_id' => $kek->key_id,
            'algorithm' => $kek->algorithm,
            'public_key_b64' => $kek->public_key_b64,
        ]);
    }

    public function storeRelease(Request $request): JsonResponse
    {
        $data = $request->validate([
            'manifest' => ['required', 'array'],
            'manifest_signature_b64' => ['required', 'string', 'max:128'],
        ]);

        $manifest = $data['manifest'];
        foreach (['spec_version', 'release_id', 'project_id', 'release_version', 'sequence_number', 'payload', 'envelope', 'signing'] as $requiredKey) {
            if (! array_key_exists($requiredKey, $manifest)) {
                return ApiError::make('INVALID_REQUEST', "Manifest missing required field: {$requiredKey}.", 400, $request);
            }
        }

        if ($manifest['spec_version'] !== '1.0') {
            return ApiError::make('INVALID_REQUEST', 'Unsupported manifest spec_version.', 400, $request);
        }

        $project = Project::where('id', $manifest['project_id'])->where('status', 'active')->first();
        if (! $project) {
            return ApiError::make('NOT_FOUND', 'Target project does not exist or is archived.', 404, $request);
        }

        $signingKeyId = (string) ($manifest['signing']['signing_key_id'] ?? '');
        $signingKey = SigningKey::where('key_id', $signingKeyId)
            ->where('purpose', 'release_signing')
            ->where('status', 'active')
            ->first();
        if (! $signingKey) {
            return ApiError::make('AUTH_FAILED', 'Release signing key is unknown or revoked.', 403, $request);
        }

        // Verify Ed25519 signature over canonical JCS manifest with domain separator.
        $jcs = CanonicalJson::encode($manifest);
        $validSig = $this->crypto->verifyCanonicalJson(
            (string) config('encrypt.domains.manifest'),
            $jcs,
            $data['manifest_signature_b64'],
            $signingKey->public_key_b64,
        );
        if (! $validSig) {
            return ApiError::make('AUTH_FAILED', 'Manifest Ed25519 signature verification failed.', 401, $request);
        }

        $serverKekId = (string) ($manifest['envelope']['server_kek_id'] ?? '');
        $kekExists = SigningKey::where('key_id', $serverKekId)
            ->where('purpose', 'server_kek')
            ->where('status', 'active')
            ->exists();
        if (! $kekExists) {
            return ApiError::make('INVALID_REQUEST', 'Referenced server_kek_id is not active.', 400, $request);
        }

        $releaseId = (string) $manifest['release_id'];
        $sequence = (int) $manifest['sequence_number'];
        $version = (string) $manifest['release_version'];

        $conflict = Release::where('id', $releaseId)
            ->orWhere(fn ($q) => $q->where('project_id', $project->id)->where('sequence_number', $sequence))
            ->orWhere(fn ($q) => $q->where('project_id', $project->id)->where('version', $version))
            ->exists();
        if ($conflict) {
            return ApiError::make('RELEASE_ALREADY_EXISTS', 'A release with that ID, version, or sequence number already exists.', 409, $request);
        }

        $release = DB::transaction(function () use ($request, $releaseId, $project, $version, $sequence, $jcs, $data, $signingKeyId, $manifest, $serverKekId) {
            $created = Release::create([
                'id' => $releaseId,
                'project_id' => $project->id,
                'version' => $version,
                'sequence_number' => $sequence,
                'spec_version' => '1.0',
                'manifest_json' => $jcs,
                'manifest_signature_b64' => $data['manifest_signature_b64'],
                'signing_key_id' => $signingKeyId,
                'archive_sha256_hex' => (string) ($manifest['payload']['archive_sha256_hex'] ?? ''),
                'archive_size_bytes' => (int) ($manifest['payload']['archive_size_bytes'] ?? 0),
                'status' => 'active',
                'created_by_user_id' => $request->user()?->id,
                'created_at' => now()->utc(),
            ]);

            ReleaseKey::create([
                'release_id' => $created->id,
                'server_kek_id' => $serverKekId,
                'scheme' => (string) ($manifest['envelope']['scheme'] ?? 'X25519-HKDF-SHA256-AES-256-GCM'),
                'ephemeral_pubkey_b64' => (string) ($manifest['envelope']['ephemeral_pubkey_b64'] ?? ''),
                'wrapped_dek_b64' => (string) ($manifest['envelope']['wrapped_dek_b64'] ?? ''),
                'created_at' => now()->utc(),
            ]);

            return $created;
        });

        $this->audit->record('cli', $request->user()?->id, 'release.registered', 'release', $release->id, [
            'project_id' => $project->id,
            'version' => $version,
            'sequence_number' => $sequence,
            'signing_key_id' => $signingKeyId,
        ], $request);

        return response()->json([
            'data' => [
                'id' => $release->id,
                'project_id' => $release->project_id,
                'version' => $release->version,
                'sequence_number' => $release->sequence_number,
                'status' => $release->status,
            ],
        ], 201);
    }
}
