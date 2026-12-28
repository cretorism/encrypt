<?php

namespace App\Http\Controllers\Api\V1\Public;

use App\Services\TrustBundleService;
use App\Support\ApiError;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class TrustBundleController
{
    public function __invoke(Request $request, TrustBundleService $trustBundle): JsonResponse
    {
        try {
            return response()->json($trustBundle->buildSignedBundle());
        } catch (\Throwable $e) {
            return ApiError::make('KEY_CUSTODY_ERROR', 'Trust bundle is not available.', 503, $request);
        }
    }
}
