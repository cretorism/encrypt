<?php

namespace App\Http\Controllers\Api\V1\Dev;

use App\Models\Project;
use App\Models\Release;
use App\Models\ReleaseKey;
use App\Models\SigningKey;
use App\Services\AuditLogger;
use App\Services\CanonicalJson;
use App\Services\CryptoEnvelopeService;
use App\Services\ManifestValidator;
use App\Support\ApiError;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class DevReleaseController
{
    public function __construct(
        private readonly CryptoEnvelopeService $crypto,
        private readonly AuditLogger $audit,
        private readonly ManifestValidator $validator,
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
        $rawBody = (string) $request->getContent();
        try {
            $decoded = json_decode($rawBody, false, 64, JSON_THROW_ON_ERROR);
        } catch (\JsonException) {
            return ApiError::make('INVALID_REQUEST', 'Request body must be valid JSON.', 400, $request);
        }

        if (! ($decoded instanceof \stdClass)) {
            return ApiError::make('INVALID_REQUEST', 'Request body must be a JSON object.', 400, $request);
        }
        if (! property_exists($decoded, 'manifest')) {
            return ApiError::make('INVALID_REQUEST', 'Request body is missing required field "manifest".', 400, $request);
        }
        if (! property_exists($decoded, 'manifest_signature_b64') || ! is_string($decoded->manifest_signature_b64) || strlen($decoded->manifest_signature_b64) > 128) {
            return ApiError::make('INVALID_REQUEST', 'manifest_signature_b64 must be a base64 string of at most 128 characters.', 400, $request);
        }

        $signatureB64 = $decoded->manifest_signature_b64;
        $rawSig = base64_decode($signatureB64, true);
        if ($rawSig === false || base64_encode($rawSig) !== $signatureB64 || strlen($rawSig) !== 64) {
            return ApiError::make('INVALID_REQUEST', 'manifest_signature_b64 must be canonical base64 encoding a 64-byte Ed25519 signature.', 400, $request);
        }

        $manifestObj = $decoded->manifest;
        $schemaErrors = $this->validator->validate($manifestObj);
        if ($schemaErrors !== []) {
            return ApiError::make(
                'INVALID_REQUEST',
                'Manifest failed schema validation.',
                400,
                $request,
                ['errors' => $schemaErrors],
            );
        }

        $project = Project::where('id', $manifestObj->project_id)->where('status', 'active')->first();
        if (! $project) {
            return ApiError::make('NOT_FOUND', 'Target project does not exist or is archived.', 404, $request);
        }

        $signingKeyId = (string) $manifestObj->signing->signing_key_id;
        $signingKey = SigningKey::where('key_id', $signingKeyId)
            ->where('purpose', 'release_signing')
            ->where('status', 'active')
            ->first();
        if (! $signingKey) {
            return ApiError::make('AUTH_FAILED', 'Release signing key is unknown or revoked.', 403, $request);
        }

        // Verify Ed25519 signature over canonical JCS manifest (stdClass preserves empty `{}` vs `[]`).
        $jcs = CanonicalJson::encode($manifestObj);
        $validSig = $this->crypto->verifyCanonicalJson(
            (string) config('encrypt.domains.manifest'),
            $jcs,
            $signatureB64,
            $signingKey->public_key_b64,
        );
        if (! $validSig) {
            return ApiError::make('AUTH_FAILED', 'Manifest Ed25519 signature verification failed.', 401, $request);
        }

        $serverKekId = (string) $manifestObj->envelope->server_kek_id;
        $kekExists = SigningKey::where('key_id', $serverKekId)
            ->where('purpose', 'server_kek')
            ->where('status', 'active')
            ->exists();
        if (! $kekExists) {
            return ApiError::make('INVALID_REQUEST', 'Referenced server_kek_id is not active.', 400, $request);
        }

        $releaseId = (string) $manifestObj->release_id;
        $sequence = (int) $manifestObj->sequence_number;
        $version = (string) $manifestObj->release_version;

        $conflict = Release::where('id', $releaseId)
            ->orWhere(fn ($q) => $q->where('project_id', $project->id)->where('sequence_number', $sequence))
            ->orWhere(fn ($q) => $q->where('project_id', $project->id)->where('version', $version))
            ->exists();
        if ($conflict) {
            return ApiError::make('RELEASE_ALREADY_EXISTS', 'A release with that ID, version, or sequence number already exists.', 409, $request);
        }

        $release = DB::transaction(function () use ($request, $releaseId, $project, $version, $sequence, $jcs, $signatureB64, $signingKeyId, $manifestObj, $serverKekId) {
            $created = Release::create([
                'id' => $releaseId,
                'project_id' => $project->id,
                'version' => $version,
                'sequence_number' => $sequence,
                'spec_version' => '1.0',
                'manifest_json' => $jcs,
                'manifest_signature_b64' => $signatureB64,
                'signing_key_id' => $signingKeyId,
                'archive_sha256_hex' => (string) $manifestObj->payload->archive_sha256_hex,
                'archive_size_bytes' => (int) $manifestObj->payload->archive_size_bytes,
                'status' => 'active',
                'created_by_user_id' => $request->user()?->id,
                'created_at' => now()->utc(),
            ]);

            ReleaseKey::create([
                'release_id' => $created->id,
                'server_kek_id' => $serverKekId,
                'scheme' => (string) $manifestObj->envelope->scheme,
                'ephemeral_pubkey_b64' => (string) $manifestObj->envelope->ephemeral_pubkey_b64,
                'wrapped_dek_b64' => (string) $manifestObj->envelope->wrapped_dek_b64,
                'created_at' => now()->utc(),
            ]);

            return $created;
        });

        $allowSecrets = property_exists($manifestObj, 'metadata')
            && $manifestObj->metadata instanceof \stdClass
            && property_exists($manifestObj->metadata, 'allow_secrets')
            && $manifestObj->metadata->allow_secrets === true;
        $this->audit->record('cli', $request->user()?->id, 'release.registered', 'release', $release->id, [
            'project_id' => $project->id,
            'version' => $version,
            'sequence_number' => $sequence,
            'signing_key_id' => $signingKeyId,
            'allow_secrets' => $allowSecrets,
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
