<?php

namespace App\Http\Controllers\Api\V1\Admin;

use App\Models\Project;
use App\Models\Release;
use App\Services\AuditLogger;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class ReleaseController
{
    public function __construct(
        private readonly AuditLogger $audit,
    ) {}

    public function index(Project $project): JsonResponse
    {
        $releases = Release::where('project_id', $project->id)
            ->orderByDesc('sequence_number')
            ->paginate(25);

        return response()->json($releases);
    }

    public function show(Release $release): JsonResponse
    {
        $release->load(['project:id,slug,name', 'signingKey:key_id,algorithm,label,status']);

        return response()->json(['data' => $release]);
    }

    public function revoke(Request $request, Release $release): JsonResponse
    {
        $data = $request->validate([
            'reason' => ['nullable', 'string', 'max:500'],
        ]);

        $release->update([
            'status' => 'revoked',
            'revoked_at' => now()->utc(),
        ]);

        $this->audit->record('user', $request->user()->id, 'release.revoked', 'release', $release->id, [
            'project_id' => $release->project_id,
            'version' => $release->version,
            'reason' => $data['reason'] ?? null,
        ], $request);

        return response()->json(['data' => $release]);
    }
}
