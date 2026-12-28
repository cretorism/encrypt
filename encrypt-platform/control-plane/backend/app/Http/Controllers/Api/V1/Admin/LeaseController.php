<?php

namespace App\Http\Controllers\Api\V1\Admin;

use App\Models\Lease;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class LeaseController
{
    public function index(Request $request): JsonResponse
    {
        $query = Lease::query()
            ->with([
                'license:id,label,project_id,client_id',
                'installation:id,hostname,status',
                'release:id,version,sequence_number',
            ]);

        foreach (['license_id', 'installation_id', 'status'] as $filter) {
            if ($value = $request->query($filter)) {
                $query->where($filter, (string) $value);
            }
        }

        return response()->json($query->orderByDesc('issued_at')->paginate(25));
    }
}
