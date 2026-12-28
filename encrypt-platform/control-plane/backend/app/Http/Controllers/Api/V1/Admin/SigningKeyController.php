<?php

namespace App\Http\Controllers\Api\V1\Admin;

use App\Models\SigningKey;
use App\Services\AuditLogger;
use App\Support\ApiError;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class SigningKeyController
{
    public function __construct(
        private readonly AuditLogger $audit,
    ) {}

    public function index(Request $request): JsonResponse
    {
        $query = SigningKey::query();
        if ($purpose = $request->query('purpose')) {
            $query->where('purpose', (string) $purpose);
        }

        return response()->json($query->orderByDesc('created_at')->paginate(50));
    }

    public function store(Request $request): JsonResponse
    {
        $data = $request->validate([
            'key_id' => ['required', 'string', 'regex:/^[a-zA-Z0-9._-]{3,64}$/', 'unique:signing_keys,key_id'],
            'purpose' => ['required', 'in:release_signing,licensing_signing,server_kek'],
            'algorithm' => ['required', 'in:Ed25519,X25519'],
            'public_key_b64' => ['required', 'string', 'max:128'],
            'label' => ['required', 'string', 'max:120'],
        ]);

        // Enforce algorithm/purpose match and exact 32-byte raw public key size.
        $expectedAlgo = $data['purpose'] === 'server_kek' ? 'X25519' : 'Ed25519';
        if ($data['algorithm'] !== $expectedAlgo) {
            return ApiError::make('INVALID_REQUEST', "Purpose {$data['purpose']} requires algorithm {$expectedAlgo}.", 400, $request);
        }

        $decoded = base64_decode($data['public_key_b64'], true);
        if ($decoded === false || strlen($decoded) !== 32) {
            return ApiError::make('INVALID_REQUEST', 'public_key_b64 must decode to exactly 32 raw bytes.', 400, $request);
        }

        $key = SigningKey::create([
            'key_id' => $data['key_id'],
            'purpose' => $data['purpose'],
            'algorithm' => $data['algorithm'],
            'public_key_b64' => $data['public_key_b64'],
            'label' => $data['label'],
            'status' => 'active',
            'created_at' => now()->utc(),
        ]);

        $this->audit->record('user', $request->user()->id, 'signing_key.registered', 'signing_key', $key->id, [
            'key_id' => $key->key_id,
            'purpose' => $key->purpose,
            'algorithm' => $key->algorithm,
        ], $request);

        return response()->json(['data' => $key], 201);
    }

    public function revoke(Request $request, SigningKey $signingKey): JsonResponse
    {
        $signingKey->update([
            'status' => 'revoked',
            'revoked_at' => now()->utc(),
        ]);

        $this->audit->record('user', $request->user()->id, 'signing_key.revoked', 'signing_key', $signingKey->id, [
            'key_id' => $signingKey->key_id,
            'purpose' => $signingKey->purpose,
        ], $request);

        return response()->json(['data' => $signingKey]);
    }
}
