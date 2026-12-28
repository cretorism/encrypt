<?php

namespace App\Http\Controllers\Api\V1\Admin;

use App\Models\AuditLog;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class AuditLogController
{
    public function index(Request $request): JsonResponse
    {
        $query = AuditLog::query();

        foreach (['actor_type', 'action', 'resource_type', 'resource_id'] as $filter) {
            if ($value = $request->query($filter)) {
                $query->where($filter, (string) $value);
            }
        }

        return response()->json($query->orderByDesc('created_at')->paginate(50));
    }
}
