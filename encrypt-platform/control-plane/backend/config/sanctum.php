<?php

use Laravel\Sanctum\Sanctum;

return [
    'stateful' => array_filter(array_map('trim', explode(',', (string) env('SANCTUM_STATEFUL_DOMAINS', 'localhost:5173,127.0.0.1:5173')))),
    'guard' => ['web'],
    'expiration' => (int) env('SANCTUM_TOKEN_EXPIRATION_MINUTES', 10080), // 7 days default
    'token_prefix' => env('SANCTUM_TOKEN_PREFIX', 'encp_'),
    'middleware' => [
        'authenticate_session' => Laravel\Sanctum\Http\Middleware\AuthenticateSession::class,
        'encrypt_cookies' => Illuminate\Cookie\Middleware\EncryptCookies::class,
        'validate_csrf_token' => Illuminate\Foundation\Http\Middleware\PreventRequestForgery::class,
    ],
];
