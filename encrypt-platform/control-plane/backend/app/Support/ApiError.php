<?php

namespace App\Support;

use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

final class ApiError
{
    public static function make(
        string $code,
        string $message,
        int $status,
        ?Request $request = null,
        array $details = [],
    ): JsonResponse {
        $requestId = $request?->attributes->get('request_id')
            ?? $request?->header('X-Request-Id')
            ?? '';

        return response()->json([
            'error' => [
                'code' => $code,
                'message' => $message,
                'request_id' => (string) $requestId,
                'details' => (object) $details,
            ],
        ], $status);
    }
}
