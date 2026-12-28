<?php

namespace App\Http\Controllers\Api\V1\Admin;

use App\Models\Deployment;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class DeploymentController
{
    public function index(Request $request): JsonResponse
    {
        $query = Deployment::query()
            ->with([
                'installation:id,license_id,hostname,os_info,arch,runtime_version,status,last_seen_at',
                'installation.license:id,label,project_id,client_id,status',
                'installation.license.project:id,slug,name',
                'installation.license.client:id,name',
                'release:id,version,sequence_number,status',
            ]);

        if ($state = $request->query('state')) {
            $query->where('state', (string) $state);
        }

        return response()->json($query->orderByDesc('updated_at')->paginate(25));
    }
}
