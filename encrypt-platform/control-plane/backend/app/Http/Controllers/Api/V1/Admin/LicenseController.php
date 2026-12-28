<?php

namespace App\Http\Controllers\Api\V1\Admin;

use App\Models\Lease;
use App\Models\License;
use App\Services\AuditLogger;
use App\Services\LicenseKeyService;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class LicenseController
{
    public function __construct(
        private readonly LicenseKeyService $keys,
        private readonly AuditLogger $audit,
    ) {}

    public function index(Request $request): JsonResponse
    {
        $query = License::query()
            ->with(['project:id,slug,name', 'client:id,name,company'])
            ->withCount(['installations' => fn ($q) => $q->where('status', 'active')]);

        foreach (['project_id', 'client_id', 'status'] as $filter) {
            if ($value = $request->query($filter)) {
                $query->where($filter, (string) $value);
            }
        }

        return response()->json($query->orderByDesc('created_at')->paginate(25));
    }

    public function store(Request $request): JsonResponse
    {
        $data = $request->validate([
            'project_id' => ['required', 'uuid', 'exists:projects,id'],
            'client_id' => ['required', 'uuid', 'exists:clients,id'],
            'label' => ['required', 'string', 'max:120'],
            'expires_at' => ['nullable', 'date'],
            'lease_ttl_seconds' => ['nullable', 'integer', 'min:3600', 'max:2592000'],
            'grace_period_seconds' => ['nullable', 'integer', 'min:0', 'max:604800'],
            'max_installations' => ['nullable', 'integer', 'min:1', 'max:100'],
            'min_sequence_number' => ['nullable', 'integer', 'min:1'],
            'features' => ['nullable', 'array'],
            'features.*' => ['string', 'max:64'],
        ]);

        $generated = $this->keys->generate();

        $license = License::create([
            'project_id' => $data['project_id'],
            'client_id' => $data['client_id'],
            'label' => $data['label'],
            'key_prefix' => $generated['prefix'],
            'key_hash_sha256' => $generated['hash_sha256'],
            'status' => 'active',
            'expires_at' => $data['expires_at'] ?? null,
            'lease_ttl_seconds' => $data['lease_ttl_seconds'] ?? (int) config('encrypt.default_lease_ttl_seconds', 1209600),
            'grace_period_seconds' => $data['grace_period_seconds'] ?? (int) config('encrypt.default_grace_period_seconds', 86400),
            'max_installations' => $data['max_installations'] ?? 1,
            'min_sequence_number' => $data['min_sequence_number'] ?? 1,
            'features_json' => json_encode(array_values($data['features'] ?? ['standard'])),
        ]);

        $this->audit->record('user', $request->user()->id, 'license.issued', 'license', $license->id, [
            'project_id' => $license->project_id,
            'client_id' => $license->client_id,
            'key_prefix' => $license->key_prefix,
        ], $request);

        // Plaintext license key is returned ONCE upon creation and never stored.
        return response()->json([
            'data' => $license->load(['project:id,slug,name', 'client:id,name,company']),
            'license_key' => $generated['plaintext'],
            'notice' => 'Store this license key securely now. It will not be shown again.',
        ], 201);
    }

    public function show(License $license): JsonResponse
    {
        $license->load([
            'project:id,slug,name',
            'client:id,name,company',
            'installations.deployment',
        ]);

        return response()->json(['data' => $license]);
    }

    public function update(Request $request, License $license): JsonResponse
    {
        $data = $request->validate([
            'label' => ['sometimes', 'string', 'max:120'],
            'expires_at' => ['nullable', 'date'],
            'lease_ttl_seconds' => ['sometimes', 'integer', 'min:3600', 'max:2592000'],
            'grace_period_seconds' => ['sometimes', 'integer', 'min:0', 'max:604800'],
            'max_installations' => ['sometimes', 'integer', 'min:1', 'max:100'],
            'min_sequence_number' => ['sometimes', 'integer', 'min:1'],
            'features' => ['sometimes', 'array'],
            'features.*' => ['string', 'max:64'],
        ]);

        $updates = $data;
        if (array_key_exists('features', $updates)) {
            $updates['features_json'] = json_encode(array_values($updates['features']));
            unset($updates['features']);
        }

        $license->fill($updates)->save();

        $this->audit->record('user', $request->user()->id, 'license.updated', 'license', $license->id, [
            'fields' => array_keys($data),
        ], $request);

        return response()->json(['data' => $license]);
    }

    public function suspend(Request $request, License $license): JsonResponse
    {
        $license->update(['status' => 'suspended']);
        $this->audit->record('user', $request->user()->id, 'license.suspended', 'license', $license->id, [], $request);

        return response()->json(['data' => $license]);
    }

    public function activate(Request $request, License $license): JsonResponse
    {
        if ($license->status === 'revoked') {
            return response()->json([
                'error' => [
                    'code' => 'LICENSE_REVOKED',
                    'message' => 'A permanently revoked license cannot be reactivated.',
                    'request_id' => (string) $request->attributes->get('request_id', ''),
                    'details' => (object) [],
                ],
            ], 409);
        }

        $license->update(['status' => 'active']);
        $this->audit->record('user', $request->user()->id, 'license.activated', 'license', $license->id, [], $request);

        return response()->json(['data' => $license]);
    }

    public function revoke(Request $request, License $license): JsonResponse
    {
        $data = $request->validate([
            'reason' => ['nullable', 'string', 'max:500'],
        ]);

        DB::transaction(function () use ($license) {
            $license->update([
                'status' => 'revoked',
                'revoked_at' => now()->utc(),
            ]);

            Lease::where('license_id', $license->id)
                ->where('status', 'active')
                ->update(['status' => 'revoked']);
        });

        $this->audit->record('user', $request->user()->id, 'license.revoked', 'license', $license->id, [
            'reason' => $data['reason'] ?? null,
        ], $request);

        return response()->json(['data' => $license]);
    }
}
