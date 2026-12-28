<?php

namespace App\Http\Controllers\Api\V1\Admin;

use App\Models\AuditLog;
use App\Models\Client;
use App\Models\Deployment;
use App\Models\Installation;
use App\Models\Lease;
use App\Models\License;
use App\Models\Project;
use App\Models\Release;
use Illuminate\Http\JsonResponse;

class DashboardController
{
    public function summary(): JsonResponse
    {
        $now = now()->utc();
        $soon = $now->copy()->addDays(3);

        return response()->json([
            'counts' => [
                'projects' => Project::where('status', 'active')->count(),
                'clients' => Client::where('status', 'active')->count(),
                'releases' => Release::where('status', 'active')->count(),
                'licenses_active' => License::where('status', 'active')->count(),
                'licenses_revoked' => License::where('status', 'revoked')->count(),
                'installations_active' => Installation::where('status', 'active')->count(),
                'deployments_running' => Deployment::where('state', 'running')->count(),
                'leases_expiring_soon' => Lease::where('status', 'active')
                    ->whereBetween('expires_at', [$now, $soon])
                    ->count(),
            ],
            'recent_audits' => AuditLog::orderByDesc('created_at')
                ->limit(15)
                ->get(['id', 'actor_type', 'action', 'resource_type', 'resource_id', 'ip_address', 'created_at']),
            'server_time' => $now->format('Y-m-d\TH:i:s\Z'),
        ]);
    }
}
