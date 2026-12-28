<?php

namespace App\Http\Middleware;

use App\Support\ApiError;
use Closure;
use Illuminate\Http\Request;
use Symfony\Component\HttpFoundation\Response;

class EnsureRole
{
    public function handle(Request $request, Closure $next, string ...$roles): Response
    {
        $user = $request->user();
        if (! $user || ! $user->is_active) {
            return ApiError::make('AUTH_FAILED', 'Account is inactive or unauthenticated.', 401, $request);
        }

        if (! $user->hasRole(...$roles)) {
            return ApiError::make('AUTH_FAILED', 'Insufficient role permissions for this action.', 403, $request);
        }

        return $next($request);
    }
}
