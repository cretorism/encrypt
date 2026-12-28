<?php

namespace App\Http\Controllers\Api\V1\Admin;

use App\Models\User;
use App\Services\AuditLogger;
use App\Support\ApiError;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;
use Illuminate\Support\Facades\Hash;

class AuthController
{
    public function __construct(
        private readonly AuditLogger $audit,
    ) {}

    public function login(Request $request): JsonResponse
    {
        $data = $request->validate([
            'email' => ['required', 'email', 'max:190'],
            'password' => ['required', 'string', 'max:256'],
            'device_name' => ['nullable', 'string', 'max:80'],
        ]);

        $user = User::where('email', strtolower($data['email']))->first();
        if (! $user || ! $user->is_active || ! Hash::check($data['password'], $user->password)) {
            $this->audit->record('system', $user?->id, 'auth.login_failed', 'user', $user?->id, [
                'email' => strtolower($data['email']),
            ], $request);

            return ApiError::make('AUTH_FAILED', 'Invalid email or password.', 401, $request);
        }

        $user->forceFill(['last_login_at' => now()->utc()])->save();

        $token = $user->createToken(
            $data['device_name'] ?? 'control-plane-web',
            ['admin:access'],
            now()->addDays(7),
        );

        $this->audit->record('user', $user->id, 'auth.login', 'user', $user->id, [], $request);

        return response()->json([
            'token' => $token->plainTextToken,
            'expires_at' => $token->accessToken->expires_at?->utc()->format('Y-m-d\TH:i:s\Z'),
            'user' => [
                'id' => $user->id,
                'name' => $user->name,
                'email' => $user->email,
                'role' => $user->role,
            ],
        ]);
    }

    public function logout(Request $request): JsonResponse
    {
        $user = $request->user();
        $user?->currentAccessToken()?->delete();

        $this->audit->record('user', $user?->id, 'auth.logout', 'user', $user?->id, [], $request);

        return response()->json(null, 204);
    }

    public function me(Request $request): JsonResponse
    {
        $user = $request->user();

        return response()->json([
            'user' => [
                'id' => $user->id,
                'name' => $user->name,
                'email' => $user->email,
                'role' => $user->role,
                'last_login_at' => $user->last_login_at?->utc()->format('Y-m-d\TH:i:s\Z'),
            ],
            'abilities' => $user->currentAccessToken()?->abilities ?? [],
        ]);
    }

    public function createDevToken(Request $request): JsonResponse
    {
        $data = $request->validate([
            'name' => ['required', 'string', 'max:80'],
            'expires_in_days' => ['nullable', 'integer', 'min:1', 'max:365'],
        ]);

        $user = $request->user();
        $expiresAt = now()->addDays((int) ($data['expires_in_days'] ?? 90));
        $token = $user->createToken($data['name'], ['project:read', 'release:publish'], $expiresAt);

        $this->audit->record('user', $user->id, 'dev_token.created', 'personal_access_token', null, [
            'name' => $data['name'],
            'expires_at' => $expiresAt->utc()->format('Y-m-d\TH:i:s\Z'),
        ], $request);

        return response()->json([
            'token' => $token->plainTextToken,
            'abilities' => ['project:read', 'release:publish'],
            'expires_at' => $expiresAt->utc()->format('Y-m-d\TH:i:s\Z'),
        ], 201);
    }
}
