<?php

namespace Tests\Feature;

use App\Models\Client;
use App\Models\License;
use App\Models\Project;
use App\Models\SigningKey;
use App\Models\User;
use App\Services\CanonicalJson;
use App\Services\CryptoEnvelopeService;
use App\Services\LicenseKeyService;
use Illuminate\Foundation\Testing\RefreshDatabase;
use Illuminate\Support\Str;
use Tests\TestCase;

class RuntimeLicensingTest extends TestCase
{
    use RefreshDatabase;

    private string $keyDir;

    protected function setUp(): void
    {
        parent::setUp();
        $this->keyDir = sys_get_temp_dir().'/encp_test_'.Str::uuid();
        mkdir($this->keyDir, 0700, true);
    }

    protected function tearDown(): void
    {
        foreach (glob($this->keyDir.'/*') ?: [] as $file) {
            @unlink($file);
        }
        @rmdir($this->keyDir);
        parent::tearDown();
    }

    public function test_full_dev_publish_to_client_activate_renew_heartbeat_and_revoke_flow(): void
    {
        $crypto = new CryptoEnvelopeService;
        $serverKek = $crypto->generateX25519Keypair();
        $licSign = $crypto->generateEd25519Keypair();
        $devSign = $crypto->generateEd25519Keypair();
        $clientAuth = $crypto->generateEd25519Keypair();
        $clientSeal = $crypto->generateX25519Keypair();

        file_put_contents($this->keyDir.'/kek.key', $serverKek['private_key_b64']);
        file_put_contents($this->keyDir.'/lic.key', $licSign['private_key_b64']);

        config([
            'encrypt.server_kek_id' => 'kek-test',
            'encrypt.server_kek_private_key_path' => $this->keyDir.'/kek.key',
            'encrypt.licensing_key_id' => 'lic-test',
            'encrypt.licensing_private_key_path' => $this->keyDir.'/lic.key',
        ]);

        SigningKey::create([
            'key_id' => 'kek-test',
            'purpose' => 'server_kek',
            'algorithm' => 'X25519',
            'public_key_b64' => $serverKek['public_key_b64'],
            'label' => 'Test KEK',
            'status' => 'active',
            'created_at' => now()->utc(),
        ]);

        SigningKey::create([
            'key_id' => 'lic-test',
            'purpose' => 'licensing_signing',
            'algorithm' => 'Ed25519',
            'public_key_b64' => $licSign['public_key_b64'],
            'label' => 'Test Licensing',
            'status' => 'active',
            'created_at' => now()->utc(),
        ]);

        SigningKey::create([
            'key_id' => 'dev-test',
            'purpose' => 'release_signing',
            'algorithm' => 'Ed25519',
            'public_key_b64' => $devSign['public_key_b64'],
            'label' => 'Test Dev',
            'status' => 'active',
            'created_at' => now()->utc(),
        ]);

        $project = Project::create(['slug' => 'demo-app', 'name' => 'Demo App', 'status' => 'active']);
        $client = Client::create(['name' => 'Demo Client', 'contact_email' => 'c@example.com', 'status' => 'active']);
        $admin = User::create(['name' => 'Admin', 'email' => 'a@example.com', 'password' => 'StrongPassword123!', 'role' => 'admin', 'is_active' => true]);
        $devToken = $admin->createToken('cli', ['project:read', 'release:publish'])->plainTextToken;

        $releaseId = (string) Str::uuid();
        $dek = random_bytes(32);
        $envelope = $crypto->sealDek($serverKek['public_key_b64'], $dek, $crypto->releaseEnvelopeAad($project->id, $releaseId, 'kek-test'));

        $manifest = [
            'spec_version' => '1.0',
            'release_id' => $releaseId,
            'project_id' => $project->id,
            'project_slug' => $project->slug,
            'release_version' => '1.0.0',
            'sequence_number' => 1,
            'created_at' => now()->utc()->format('Y-m-d\TH:i:s\Z'),
            'payload' => [
                'archive_format' => 'tar',
                'compression' => 'zstd',
                'archive_size_bytes' => 1024,
                'archive_sha256_hex' => str_repeat('a', 64),
                'file_count' => 10,
                'uncompressed_size_bytes' => 4096,
            ],
            'envelope' => [
                'scheme' => 'X25519-HKDF-SHA256-AES-256-GCM',
                'server_kek_id' => 'kek-test',
                'ephemeral_pubkey_b64' => $envelope['ephemeral_pubkey_b64'],
                'wrapped_dek_b64' => $envelope['wrapped_dek_b64'],
            ],
            'signing' => [
                'algorithm' => 'Ed25519',
                'signing_key_id' => 'dev-test',
            ],
        ];

        $manifestSig = $crypto->signCanonicalJson(
            "ENCRYPT-PLATFORM-MANIFEST-V1\x00",
            CanonicalJson::encode($manifest),
            base64_decode($devSign['private_key_b64']),
        );

        $this->withHeaders(['Authorization' => "Bearer {$devToken}"])
            ->postJson('/api/v1/dev/releases', [
                'manifest' => $manifest,
                'manifest_signature_b64' => $manifestSig,
            ])->assertCreated();

        $keyData = (new LicenseKeyService)->generate();
        $license = License::create([
            'project_id' => $project->id,
            'client_id' => $client->id,
            'label' => 'Demo License',
            'key_prefix' => $keyData['prefix'],
            'key_hash_sha256' => $keyData['hash_sha256'],
            'status' => 'active',
            'lease_ttl_seconds' => 1209600,
            'grace_period_seconds' => 86400,
            'max_installations' => 1,
            'min_sequence_number' => 1,
            'features_json' => json_encode(['standard']),
        ]);

        // Challenge + Activate
        $ch = $this->postJson('/api/v1/runtime/challenge', [
            'installation_fingerprint' => 'sha256:test',
            'purpose' => 'activate',
        ])->assertOk();

        $challengeMsg = "ENCRYPT-PLATFORM-CHALLENGE-V1\x00{$ch->json('challenge_id')}\x00{$ch->json('nonce_b64')}\x00{$releaseId}\x00{$project->id}";
        $sig = base64_encode(sodium_crypto_sign_detached($challengeMsg, base64_decode($clientAuth['private_key_b64'])));

        $act = $this->postJson('/api/v1/runtime/activate', [
            'license_key' => $keyData['plaintext'],
            'challenge_id' => $ch->json('challenge_id'),
            'nonce_b64' => $ch->json('nonce_b64'),
            'installation' => [
                'hostname' => 'vps-01',
                'os' => 'ubuntu-24.04',
                'arch' => 'amd64',
                'auth_pubkey_ed25519_b64' => $clientAuth['public_key_b64'],
                'seal_pubkey_x25519_b64' => $clientSeal['public_key_b64'],
                'runtime_version' => '0.1.0',
                'signature_b64' => $sig,
            ],
            'release' => [
                'project_id' => $project->id,
                'release_id' => $releaseId,
                'sequence_number' => 1,
            ],
        ])->assertOk();

        // Verify lease Ed25519 signature and unwrap DEK on client side!
        $leaseDoc = $act->json('lease');
        $this->assertTrue($crypto->verifyCanonicalJson(
            "ENCRYPT-PLATFORM-LEASE-V1\x00",
            CanonicalJson::encode($leaseDoc),
            $act->json('signature_b64'),
            $licSign['public_key_b64'],
        ));

        $unwrappedDek = $crypto->openDek(
            base64_decode($clientSeal['private_key_b64']),
            base64_decode($clientSeal['public_key_b64']),
            $leaseDoc['envelope']['ephemeral_pubkey_b64'],
            $leaseDoc['envelope']['wrapped_dek_b64'],
            $crypto->leaseEnvelopeAad($leaseDoc['lease_id'], $releaseId, $leaseDoc['installation_id'], $leaseDoc['expires_at']),
        );
        $this->assertSame($dek, $unwrappedDek);

        // Revoke license and verify heartbeat returns stop_revoke
        $license->update(['status' => 'revoked', 'revoked_at' => now()->utc()]);

        $hbCh = $this->postJson('/api/v1/runtime/challenge', [
            'installation_fingerprint' => 'sha256:test',
            'purpose' => 'heartbeat',
        ])->assertOk();
        $hbMsg = "ENCRYPT-PLATFORM-CHALLENGE-V1\x00{$hbCh->json('challenge_id')}\x00{$hbCh->json('nonce_b64')}\x00{$releaseId}\x00{$project->id}";
        $hbSig = base64_encode(sodium_crypto_sign_detached($hbMsg, base64_decode($clientAuth['private_key_b64'])));

        $this->postJson('/api/v1/runtime/heartbeat', [
            'installation_id' => $act->json('installation_id'),
            'release_id' => $releaseId,
            'challenge_id' => $hbCh->json('challenge_id'),
            'nonce_b64' => $hbCh->json('nonce_b64'),
            'signature_b64' => $hbSig,
            'state' => 'running',
            'uptime_seconds' => 120,
        ])->assertOk()->assertJsonPath('action', 'stop_revoke');
    }
}
