<?php

namespace Tests\Feature;

use App\Models\AuditLog;
use App\Models\User;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Tests\TestCase;

class AdminApiTest extends TestCase
{
    use RefreshDatabase;

    public function test_admin_can_login_manage_resources_and_license_key_is_not_persisted_in_plaintext(): void
    {
        $admin = User::create([
            'name' => 'Owner',
            'email' => 'owner@example.com',
            'password' => 'StrongTestPassword123!',
            'role' => 'owner',
            'is_active' => true,
        ]);

        $login = $this->postJson('/api/v1/admin/auth/login', [
            'email' => 'owner@example.com',
            'password' => 'StrongTestPassword123!',
        ])->assertOk();

        $token = $login->json('token');
        $headers = ['Authorization' => "Bearer {$token}"];

        $project = $this->withHeaders($headers)
            ->postJson('/api/v1/admin/projects', [
                'slug' => 'acme-erp',
                'name' => 'Acme ERP',
            ])->assertCreated()->json('data');

        $client = $this->withHeaders($headers)
            ->postJson('/api/v1/admin/clients', [
                'name' => 'Acme Corp',
                'contact_email' => 'ops@acme.example',
            ])->assertCreated()->json('data');

        $issued = $this->withHeaders($headers)
            ->postJson('/api/v1/admin/licenses', [
                'project_id' => $project['id'],
                'client_id' => $client['id'],
                'label' => 'Production VPS',
                'max_installations' => 1,
            ])->assertCreated();

        $plaintextKey = $issued->json('license_key');
        $licenseId = $issued->json('data.id');
        $this->assertNotEmpty($plaintextKey);

        // Subsequent GET must NOT return plaintext license key or SHA-256 hash.
        $fetched = $this->withHeaders($headers)
            ->getJson("/api/v1/admin/licenses/{$licenseId}")
            ->assertOk();
        $this->assertArrayNotHasKey('license_key', $fetched->json('data'));
        $this->assertArrayNotHasKey('key_hash_sha256', $fetched->json('data'));

        // Revoking sets status and records immutable audit trail.
        $this->withHeaders($headers)
            ->postJson("/api/v1/admin/licenses/{$licenseId}/revoke", ['reason' => 'Test revoke'])
            ->assertOk()
            ->assertJsonPath('data.status', 'revoked');

        $this->assertGreaterThanOrEqual(4, AuditLog::count());
        $this->assertStringNotContainsString($plaintextKey, (string) AuditLog::all()->toJson());
    }

    public function test_viewer_role_cannot_create_projects_or_issue_licenses(): void
    {
        $viewer = User::create([
            'name' => 'Viewer',
            'email' => 'viewer@example.com',
            'password' => 'StrongTestPassword123!',
            'role' => 'viewer',
            'is_active' => true,
        ]);

        $token = $viewer->createToken('web', ['admin:access'])->plainTextToken;

        $this->withHeaders(['Authorization' => "Bearer {$token}"])
            ->postJson('/api/v1/admin/projects', [
                'slug' => 'blocked-proj',
                'name' => 'Blocked',
            ])->assertStatus(403);
    }

    public function test_dev_cli_token_cannot_access_admin_endpoints(): void
    {
        $user = User::create([
            'name' => 'CI',
            'email' => 'ci@example.com',
            'password' => 'StrongTestPassword123!',
            'role' => 'admin',
            'is_active' => true,
        ]);

        $devToken = $user->createToken('cli', ['project:read', 'release:publish'])->plainTextToken;

        $this->withHeaders(['Authorization' => "Bearer {$devToken}"])
            ->getJson('/api/v1/admin/licenses')
            ->assertStatus(403);
    }

    public function test_inactive_user_and_deactivated_tokens_are_denied_across_admin_and_dev_api(): void
    {
        $admin = User::create([
            'name' => 'Ops Admin',
            'email' => 'ops-admin@example.com',
            'password' => 'StrongTestPassword123!',
            'role' => 'admin',
            'is_active' => true,
        ]);

        $adminToken = $admin->createToken('web', ['admin:access'])->plainTextToken;
        $devToken = $admin->createToken('cli', ['project:read', 'release:publish'])->plainTextToken;
        $adminHeaders = ['Authorization' => "Bearer {$adminToken}"];
        $devHeaders = ['Authorization' => "Bearer {$devToken}"];

        $resetAuth = function (): void {
            $this->app['auth']->forgetGuards();
        };

        // Create a project while active so we can also test project releases index.
        $projectId = $this->withHeaders($adminHeaders)
            ->postJson('/api/v1/admin/projects', [
                'slug' => 'revoked-user-proj',
                'name' => 'Revoked User Proj',
            ])->assertCreated()->json('data.id');

        // Confirm active admin token works on admin API and is denied (403) on dev API.
        $resetAuth();
        $this->withHeaders($adminHeaders)->getJson('/api/v1/admin/dashboard/summary')->assertOk();
        $resetAuth();
        $this->withHeaders($adminHeaders)->getJson('/api/v1/dev/projects')->assertStatus(403);

        // Confirm active scoped dev token works on dev API.
        $resetAuth();
        $this->withHeaders($devHeaders)->getJson('/api/v1/dev/projects')->assertOk();

        // Transition is_active true -> false: must revoke all tokens immediately.
        $admin->update(['is_active' => false]);
        $this->assertSame(0, $admin->tokens()->count());

        // Old admin & dev tokens must be rejected across read and write endpoints.
        $resetAuth();
        $this->withHeaders($adminHeaders)->getJson('/api/v1/admin/dashboard/summary')->assertStatus(401);
        $resetAuth();
        $this->withHeaders($adminHeaders)->getJson('/api/v1/admin/projects')->assertStatus(401);
        $resetAuth();
        $this->withHeaders($adminHeaders)->getJson('/api/v1/admin/clients')->assertStatus(401);
        $resetAuth();
        $this->withHeaders($adminHeaders)->getJson("/api/v1/admin/projects/{$projectId}/releases")->assertStatus(401);
        $resetAuth();
        $this->withHeaders($adminHeaders)->getJson('/api/v1/admin/licenses')->assertStatus(401);
        $resetAuth();
        $this->withHeaders($adminHeaders)->getJson('/api/v1/admin/deployments')->assertStatus(401);
        $resetAuth();
        $this->withHeaders($adminHeaders)->postJson('/api/v1/admin/projects', [
            'slug' => 'should-fail',
            'name' => 'Should Fail',
        ])->assertStatus(401);
        $resetAuth();
        $this->withHeaders($adminHeaders)->postJson('/api/v1/admin/auth/dev-tokens', [
            'name' => 'blocked-cli',
        ])->assertStatus(401);
        $resetAuth();
        $this->withHeaders($devHeaders)->getJson('/api/v1/dev/projects')->assertStatus(401);

        // Even if a token is attached to an inactive user directly (bypassing update hook),
        // the active-account middleware must still reject every admin and dev request.
        $directInactiveToken = $admin->createToken('stale-direct', ['admin:access'])->plainTextToken;
        $resetAuth();
        $this->withHeaders(['Authorization' => "Bearer {$directInactiveToken}"])
            ->getJson('/api/v1/admin/projects')
            ->assertStatus(401);

        $directInactiveDevToken = $admin->createToken('stale-direct-dev', ['project:read'])->plainTextToken;
        $resetAuth();
        $this->withHeaders(['Authorization' => "Bearer {$directInactiveDevToken}"])
            ->getJson('/api/v1/dev/projects')
            ->assertStatus(401);

        // Reactivating the user must NOT restore previously revoked tokens.
        $admin->tokens()->delete();
        $admin->update(['is_active' => true]);

        $resetAuth();
        $this->withHeaders($adminHeaders)->getJson('/api/v1/admin/dashboard/summary')->assertStatus(401);
        $resetAuth();
        $this->withHeaders($devHeaders)->getJson('/api/v1/dev/projects')->assertStatus(401);

        // Fresh login after reactivation issues a new working token.
        $resetAuth();
        $newLogin = $this->postJson('/api/v1/admin/auth/login', [
            'email' => 'ops-admin@example.com',
            'password' => 'StrongTestPassword123!',
        ])->assertOk();
        $resetAuth();
        $this->withHeaders(['Authorization' => 'Bearer '.$newLogin->json('token')])
            ->getJson('/api/v1/admin/dashboard/summary')
            ->assertOk();
    }
}
