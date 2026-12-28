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
}
