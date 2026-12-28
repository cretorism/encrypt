<?php

use App\Http\Controllers\Api\V1\Admin\AuditLogController;
use App\Http\Controllers\Api\V1\Admin\AuthController;
use App\Http\Controllers\Api\V1\Admin\ClientController;
use App\Http\Controllers\Api\V1\Admin\DashboardController;
use App\Http\Controllers\Api\V1\Admin\DeploymentController;
use App\Http\Controllers\Api\V1\Admin\InstallationController;
use App\Http\Controllers\Api\V1\Admin\LeaseController;
use App\Http\Controllers\Api\V1\Admin\LicenseController;
use App\Http\Controllers\Api\V1\Admin\ProjectController;
use App\Http\Controllers\Api\V1\Admin\ReleaseController;
use App\Http\Controllers\Api\V1\Admin\SigningKeyController;
use App\Http\Controllers\Api\V1\Dev\DevReleaseController;
use App\Http\Controllers\Api\V1\Public\TrustBundleController;
use App\Http\Controllers\Api\V1\Runtime\RuntimeLicensingController;
use Illuminate\Support\Facades\Route;

Route::prefix('v1')->group(function () {
    // Public signed trust bundle
    Route::get('/public/trust-bundle', TrustBundleController::class);

    // Admin authentication
    Route::post('/admin/auth/login', [AuthController::class, 'login'])
        ->middleware('throttle:auth-login');

    // Admin Control Plane API (Sanctum + explicit admin:access ability + RBAC)
    Route::prefix('admin')
        ->middleware(['auth:sanctum', 'active', 'abilities:admin:access'])
        ->group(function () {
            Route::post('/auth/logout', [AuthController::class, 'logout']);
            Route::get('/auth/me', [AuthController::class, 'me']);

            Route::post('/auth/dev-tokens', [AuthController::class, 'createDevToken'])
                ->middleware('role:owner,admin');

            // Read-only accessible to all active roles
            Route::get('/dashboard/summary', [DashboardController::class, 'summary']);
            Route::get('/projects', [ProjectController::class, 'index']);
            Route::get('/projects/{project}', [ProjectController::class, 'show']);
            Route::get('/projects/{project}/releases', [ReleaseController::class, 'index']);
            Route::get('/releases/{release}', [ReleaseController::class, 'show']);
            Route::get('/clients', [ClientController::class, 'index']);
            Route::get('/clients/{client}', [ClientController::class, 'show']);
            Route::get('/licenses', [LicenseController::class, 'index']);
            Route::get('/licenses/{license}', [LicenseController::class, 'show']);
            Route::get('/installations', [InstallationController::class, 'index']);
            Route::get('/deployments', [DeploymentController::class, 'index']);
            Route::get('/leases', [LeaseController::class, 'index']);
            Route::get('/signing-keys', [SigningKeyController::class, 'index']);
            Route::get('/audit-logs', [AuditLogController::class, 'index']);

            // Operator+ mutations
            Route::middleware('role:owner,admin,operator')->group(function () {
                Route::post('/clients', [ClientController::class, 'store']);
                Route::patch('/clients/{client}', [ClientController::class, 'update']);

                Route::post('/licenses', [LicenseController::class, 'store']);
                Route::patch('/licenses/{license}', [LicenseController::class, 'update']);
                Route::post('/licenses/{license}/suspend', [LicenseController::class, 'suspend']);
                Route::post('/licenses/{license}/activate', [LicenseController::class, 'activate']);
                Route::post('/licenses/{license}/revoke', [LicenseController::class, 'revoke']);

                Route::post('/installations/{installation}/revoke', [InstallationController::class, 'revoke']);
            });

            // Admin / Owner privileged mutations
            Route::middleware('role:owner,admin')->group(function () {
                Route::post('/projects', [ProjectController::class, 'store']);
                Route::patch('/projects/{project}', [ProjectController::class, 'update']);
                Route::delete('/projects/{project}', [ProjectController::class, 'destroy']);

                Route::post('/releases/{release}/revoke', [ReleaseController::class, 'revoke']);

                Route::post('/signing-keys', [SigningKeyController::class, 'store']);
                Route::post('/signing-keys/{signingKey}/revoke', [SigningKeyController::class, 'revoke']);
            });
        });

    // Developer CLI API (scoped Sanctum tokens — cannot access /admin/*)
    Route::prefix('dev')
        ->middleware(['auth:sanctum', 'active'])
        ->group(function () {
            Route::get('/projects', [DevReleaseController::class, 'projects'])
                ->middleware('abilities:project:read');
            Route::get('/projects/{slug}/next-sequence', [DevReleaseController::class, 'nextSequence'])
                ->middleware('abilities:project:read');
            Route::get('/server-kek', [DevReleaseController::class, 'serverKek'])
                ->middleware('abilities:project:read');
            Route::post('/releases', [DevReleaseController::class, 'storeRelease'])
                ->middleware('abilities:release:publish');
        });

    // Client Runtime Licensing API (Ed25519 challenge-response authenticated)
    Route::prefix('runtime')->group(function () {
        Route::post('/challenge', [RuntimeLicensingController::class, 'challenge'])
            ->middleware('throttle:runtime-challenge');
        Route::post('/activate', [RuntimeLicensingController::class, 'activate'])
            ->middleware('throttle:runtime-activate');
        Route::post('/leases/renew', [RuntimeLicensingController::class, 'renew'])
            ->middleware('throttle:runtime-activate');
        Route::post('/heartbeat', [RuntimeLicensingController::class, 'heartbeat'])
            ->middleware('throttle:runtime-challenge');
    });
});
