<?php

namespace App\Http\Controllers\Api\V1\Admin;

use App\Models\Deployment;
use App\Models\Installation;
use App\Models\Lease;
use App\Services\AuditLogger;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\DB;

class InstallationController
{
    public function __construct(
        private readonly AuditLogger $audit,
    ) {}

    public function index(Request $request): JsonResponse
    {
        $query = Installation::query()
            ->with([
                'license:id,label,project_id,client_id,status',
                'license.project:id,slug,name',
                'license.client:id,name',
                'deployment',
            ]);

        foreach (['license_id', 'status'] as $filter) {
            if ($value = $request->query($filter)) {
                $query->where($filter, (string) $value);
            }
        }

        return response()->json($query->orderByDesc('created_at')->paginate(25));
    }

    public function revoke(Request $request, Installation $installation): JsonResponse
    {
        $data = $request->validate([
            'reason' => ['nullable', 'string', 'max:500'],
        ]);

        DB::transaction(function () use ($installation) {
            $installation->update([
                'status' => 'revoked',
                'revoked_at' => now()->utc(),
            ]);

            Lease::where('installation_id', $installation->id)
                ->where('status', 'active')
                ->update(['status' => 'revoked']);

            Deployment::where('installation_id', $installation->id)
                ->update(['state' => 'revoked']);
        });

        $this->audit->record('user', $request->user()->id, 'installation.revoked', 'installation', $installation->id, [
            'license_id' => $installation->license_id,
            'hostname' => $installation->hostname,
            'reason' => $data['reason'] ?? null,
        ], $request);

        return response()->json(['data' => $installation]);
    }
}
