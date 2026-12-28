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

    /**
     * @return array<string, mixed>
     */
    private function seedEnvironment(): array
    {
        $crypto = new CryptoEnvelopeService;
        $serverKek = $crypto->generateX25519Keypair();
        $licSign = $crypto->generateEd25519Keypair();
        $devSign = $crypto->generateEd25519Keypair();
        $clientAuth = $crypto->generateEd25519Keypair();
        $clientSeal = $crypto->generateX25519Keypair();

        file_put_contents($this->keyDir.'/kek.key', $serverKek['private_key_b64']);
        chmod($this->keyDir.'/kek.key', 0400);
        file_put_contents($this->keyDir.'/lic.key', $licSign['private_key_b64']);
        chmod($this->keyDir.'/lic.key', 0400);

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

        $archiveHash = str_repeat('a', 64);
        $ciphertextHash = str_repeat('b', 64);
        $manifest = [
            'spec_version' => '1.0',
            'release_id' => $releaseId,
            'project_id' => $project->id,
            'project_slug' => $project->slug,
            'release_version' => '1.0.0',
            'sequence_number' => 1,
            'created_at' => now()->utc()->format('Y-m-d\TH:i:s\Z'),
            'app' => [
                'type' => 'laravel',
                'framework_version' => '^11.0',
                'php_version' => '8.3',
                'document_root' => 'public',
                'healthcheck_path' => '/up',
                'recommended_tmpfs_mb' => 512,
                'persistent_paths' => ['storage/app', 'storage/logs', '.env'],
                'listen_port' => 18080,
            ],
            'payload' => [
                'archive_format' => 'tar',
                'compression' => 'gzip',
                'archive_size_bytes' => 1024,
                'archive_sha256_hex' => $archiveHash,
                'ciphertext_sha256_hex' => $ciphertextHash,
                'file_count' => 10,
                'uncompressed_size_bytes' => 4096,
            ],
            'encryption' => [
                'algorithm' => 'AES-256-GCM',
                'chunk_size_bytes' => 4194304,
                'total_chunks' => 1,
                'nonce_prefix_b64' => base64_encode(str_repeat("\x01", 8)),
                'aad_version' => 1,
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
            'max_installations' => 2,
            'min_sequence_number' => 1,
            'features_json' => json_encode(['standard']),
        ]);

        $fingerprint = 'sha256:'.hash('sha256', $clientAuth['public_key_b64'].'|'.$clientSeal['public_key_b64']);

        return compact(
            'crypto',
            'serverKek',
            'licSign',
            'devSign',
            'clientAuth',
            'clientSeal',
            'project',
            'devToken',
            'releaseId',
            'dek',
            'archiveHash',
            'ciphertextHash',
            'manifest',
            'keyData',
            'license',
            'fingerprint',
        );
    }

    public function test_full_dev_publish_to_client_activate_renew_heartbeat_and_revoke_flow(): void
    {
        $env = $this->seedEnvironment();
        $crypto = $env['crypto'];

        // Challenge + Activate (bound to exact installation fingerprint + artifact digest)
        $ch = $this->postJson('/api/v1/runtime/challenge', [
            'installation_fingerprint' => $env['fingerprint'],
            'purpose' => 'activate',
        ])->assertOk();

        $challengeMsg = "ENCRYPT-PLATFORM-CHALLENGE-V1\x00{$ch->json('challenge_id')}\x00{$ch->json('nonce_b64')}\x00{$env['releaseId']}\x00{$env['project']->id}";
        $sig = base64_encode(sodium_crypto_sign_detached($challengeMsg, base64_decode($env['clientAuth']['private_key_b64'])));

        $act = $this->postJson('/api/v1/runtime/activate', [
            'license_key' => $env['keyData']['plaintext'],
            'challenge_id' => $ch->json('challenge_id'),
            'nonce_b64' => $ch->json('nonce_b64'),
            'installation' => [
                'hostname' => 'vps-01',
                'os' => 'ubuntu-24.04',
                'arch' => 'amd64',
                'auth_pubkey_ed25519_b64' => $env['clientAuth']['public_key_b64'],
                'seal_pubkey_x25519_b64' => $env['clientSeal']['public_key_b64'],
                'runtime_version' => '0.1.0',
                'signature_b64' => $sig,
            ],
            'release' => [
                'project_id' => $env['project']->id,
                'release_id' => $env['releaseId'],
                'sequence_number' => 1,
                'archive_sha256_hex' => $env['archiveHash'],
                'ciphertext_sha256_hex' => $env['ciphertextHash'],
            ],
        ])->assertOk();

        // Verify lease Ed25519 signature and unwrap DEK on client side
        $leaseDoc = $act->json('lease');
        $this->assertTrue($crypto->verifyCanonicalJson(
            "ENCRYPT-PLATFORM-LEASE-V1\x00",
            CanonicalJson::encode($leaseDoc),
            $act->json('signature_b64'),
            $env['licSign']['public_key_b64'],
        ));

        $unwrappedDek = $crypto->openDek(
            base64_decode($env['clientSeal']['private_key_b64']),
            base64_decode($env['clientSeal']['public_key_b64']),
            $leaseDoc['envelope']['ephemeral_pubkey_b64'],
            $leaseDoc['envelope']['wrapped_dek_b64'],
            $crypto->leaseEnvelopeAad($leaseDoc['lease_id'], $env['releaseId'], $leaseDoc['installation_id'], $leaseDoc['expires_at']),
        );
        $this->assertSame($env['dek'], $unwrappedDek);

        // Renew with valid digest succeeds
        $rnCh = $this->postJson('/api/v1/runtime/challenge', [
            'installation_fingerprint' => $env['fingerprint'],
            'purpose' => 'renew',
        ])->assertOk();
        $rnMsg = "ENCRYPT-PLATFORM-CHALLENGE-V1\x00{$rnCh->json('challenge_id')}\x00{$rnCh->json('nonce_b64')}\x00{$env['releaseId']}\x00{$env['project']->id}";
        $rnSig = base64_encode(sodium_crypto_sign_detached($rnMsg, base64_decode($env['clientAuth']['private_key_b64'])));

        $this->postJson('/api/v1/runtime/leases/renew', [
            'installation_id' => $act->json('installation_id'),
            'challenge_id' => $rnCh->json('challenge_id'),
            'nonce_b64' => $rnCh->json('nonce_b64'),
            'signature_b64' => $rnSig,
            'release' => [
                'project_id' => $env['project']->id,
                'release_id' => $env['releaseId'],
                'sequence_number' => 1,
                'archive_sha256_hex' => $env['archiveHash'],
                'ciphertext_sha256_hex' => $env['ciphertextHash'],
            ],
        ])->assertOk();

        // Revoke license and verify canonical signed heartbeat returns stop_revoke
        $env['license']->update(['status' => 'revoked', 'revoked_at' => now()->utc()]);

        $hbCh = $this->postJson('/api/v1/runtime/challenge', [
            'installation_fingerprint' => $env['fingerprint'],
            'purpose' => 'heartbeat',
        ])->assertOk();
        $hbPayload = [
            'challenge_id' => $hbCh->json('challenge_id'),
            'error_code' => '',
            'installation_id' => $act->json('installation_id'),
            'listen_addr' => '127.0.0.1:18080',
            'nonce_b64' => $hbCh->json('nonce_b64'),
            'project_id' => $env['project']->id,
            'release_id' => $env['releaseId'],
            'state' => 'running',
            'uptime_seconds' => 120,
        ];
        $hbSig = $crypto->signCanonicalJson(
            "ENCRYPT-PLATFORM-HEARTBEAT-V1\x00",
            CanonicalJson::encode($hbPayload),
            base64_decode($env['clientAuth']['private_key_b64']),
        );

        $this->postJson('/api/v1/runtime/heartbeat', [
            'installation_id' => $act->json('installation_id'),
            'release_id' => $env['releaseId'],
            'challenge_id' => $hbCh->json('challenge_id'),
            'nonce_b64' => $hbCh->json('nonce_b64'),
            'signature_b64' => $hbSig,
            'state' => 'running',
            'uptime_seconds' => 120,
            'listen_addr' => '127.0.0.1:18080',
            'error_code' => '',
        ])->assertOk()->assertJsonPath('action', 'stop_revoke');

        // Replaying the same heartbeat challenge must fail
        $this->postJson('/api/v1/runtime/heartbeat', [
            'installation_id' => $act->json('installation_id'),
            'release_id' => $env['releaseId'],
            'challenge_id' => $hbCh->json('challenge_id'),
            'nonce_b64' => $hbCh->json('nonce_b64'),
            'signature_b64' => $hbSig,
            'state' => 'running',
            'uptime_seconds' => 120,
            'listen_addr' => '127.0.0.1:18080',
            'error_code' => '',
        ])->assertStatus(401)->assertJsonPath('error.code', 'CHALLENGE_EXPIRED');
    }

    public function test_challenge_cannot_be_consumed_by_different_installation_fingerprint(): void
    {
        $env = $this->seedEnvironment();

        // Challenge minted for an unrelated fingerprint
        $ch = $this->postJson('/api/v1/runtime/challenge', [
            'installation_fingerprint' => 'sha256:'.str_repeat('f', 64),
            'purpose' => 'activate',
        ])->assertOk();

        $challengeMsg = "ENCRYPT-PLATFORM-CHALLENGE-V1\x00{$ch->json('challenge_id')}\x00{$ch->json('nonce_b64')}\x00{$env['releaseId']}\x00{$env['project']->id}";
        $sig = base64_encode(sodium_crypto_sign_detached($challengeMsg, base64_decode($env['clientAuth']['private_key_b64'])));

        $this->postJson('/api/v1/runtime/activate', [
            'license_key' => $env['keyData']['plaintext'],
            'challenge_id' => $ch->json('challenge_id'),
            'nonce_b64' => $ch->json('nonce_b64'),
            'installation' => [
                'hostname' => 'vps-attacker',
                'os' => 'ubuntu-24.04',
                'arch' => 'amd64',
                'auth_pubkey_ed25519_b64' => $env['clientAuth']['public_key_b64'],
                'seal_pubkey_x25519_b64' => $env['clientSeal']['public_key_b64'],
                'runtime_version' => '0.1.0',
                'signature_b64' => $sig,
            ],
            'release' => [
                'project_id' => $env['project']->id,
                'release_id' => $env['releaseId'],
                'sequence_number' => 1,
                'archive_sha256_hex' => $env['archiveHash'],
            ],
        ])->assertStatus(401)->assertJsonPath('error.code', 'CHALLENGE_EXPIRED');
    }

    public function test_tampered_heartbeat_fields_are_rejected(): void
    {
        $env = $this->seedEnvironment();
        $crypto = $env['crypto'];

        $ch = $this->postJson('/api/v1/runtime/challenge', [
            'installation_fingerprint' => $env['fingerprint'],
            'purpose' => 'activate',
        ])->assertOk();
        $challengeMsg = "ENCRYPT-PLATFORM-CHALLENGE-V1\x00{$ch->json('challenge_id')}\x00{$ch->json('nonce_b64')}\x00{$env['releaseId']}\x00{$env['project']->id}";
        $sig = base64_encode(sodium_crypto_sign_detached($challengeMsg, base64_decode($env['clientAuth']['private_key_b64'])));

        $act = $this->postJson('/api/v1/runtime/activate', [
            'license_key' => $env['keyData']['plaintext'],
            'challenge_id' => $ch->json('challenge_id'),
            'nonce_b64' => $ch->json('nonce_b64'),
            'installation' => [
                'hostname' => 'vps-01',
                'os' => 'ubuntu-24.04',
                'arch' => 'amd64',
                'auth_pubkey_ed25519_b64' => $env['clientAuth']['public_key_b64'],
                'seal_pubkey_x25519_b64' => $env['clientSeal']['public_key_b64'],
                'runtime_version' => '0.1.0',
                'signature_b64' => $sig,
            ],
            'release' => [
                'project_id' => $env['project']->id,
                'release_id' => $env['releaseId'],
                'sequence_number' => 1,
                'archive_sha256_hex' => $env['archiveHash'],
            ],
        ])->assertOk();

        $hbCh = $this->postJson('/api/v1/runtime/challenge', [
            'installation_fingerprint' => $env['fingerprint'],
            'purpose' => 'heartbeat',
        ])->assertOk();

        $signedPayload = [
            'challenge_id' => $hbCh->json('challenge_id'),
            'error_code' => '',
            'installation_id' => $act->json('installation_id'),
            'listen_addr' => '127.0.0.1:18080',
            'nonce_b64' => $hbCh->json('nonce_b64'),
            'project_id' => $env['project']->id,
            'release_id' => $env['releaseId'],
            'state' => 'running',
            'uptime_seconds' => 120,
        ];
        $hbSig = $crypto->signCanonicalJson(
            "ENCRYPT-PLATFORM-HEARTBEAT-V1\x00",
            CanonicalJson::encode($signedPayload),
            base64_decode($env['clientAuth']['private_key_b64']),
        );

        // Alter state & uptime_seconds without re-signing
        $this->postJson('/api/v1/runtime/heartbeat', [
            'installation_id' => $act->json('installation_id'),
            'release_id' => $env['releaseId'],
            'challenge_id' => $hbCh->json('challenge_id'),
            'nonce_b64' => $hbCh->json('nonce_b64'),
            'signature_b64' => $hbSig,
            'state' => 'degraded',
            'uptime_seconds' => 9999,
            'listen_addr' => '127.0.0.1:18080',
            'error_code' => 'TAMPERED',
        ])->assertStatus(401)->assertJsonPath('error.code', 'AUTH_FAILED');
    }

    public function test_artifact_digest_mismatch_blocks_activation_and_renewal(): void
    {
        $env = $this->seedEnvironment();

        $ch = $this->postJson('/api/v1/runtime/challenge', [
            'installation_fingerprint' => $env['fingerprint'],
            'purpose' => 'activate',
        ])->assertOk();
        $challengeMsg = "ENCRYPT-PLATFORM-CHALLENGE-V1\x00{$ch->json('challenge_id')}\x00{$ch->json('nonce_b64')}\x00{$env['releaseId']}\x00{$env['project']->id}";
        $sig = base64_encode(sodium_crypto_sign_detached($challengeMsg, base64_decode($env['clientAuth']['private_key_b64'])));

        $this->postJson('/api/v1/runtime/activate', [
            'license_key' => $env['keyData']['plaintext'],
            'challenge_id' => $ch->json('challenge_id'),
            'nonce_b64' => $ch->json('nonce_b64'),
            'installation' => [
                'hostname' => 'vps-01',
                'os' => 'ubuntu-24.04',
                'arch' => 'amd64',
                'auth_pubkey_ed25519_b64' => $env['clientAuth']['public_key_b64'],
                'seal_pubkey_x25519_b64' => $env['clientSeal']['public_key_b64'],
                'runtime_version' => '0.1.0',
                'signature_b64' => $sig,
            ],
            'release' => [
                'project_id' => $env['project']->id,
                'release_id' => $env['releaseId'],
                'sequence_number' => 1,
                'archive_sha256_hex' => str_repeat('c', 64),
            ],
        ])->assertStatus(403)->assertJsonPath('error.code', 'ARTIFACT_DIGEST_MISMATCH');

        // Activate cleanly, then try renewing with mismatched ciphertext hash
        $ch2 = $this->postJson('/api/v1/runtime/challenge', [
            'installation_fingerprint' => $env['fingerprint'],
            'purpose' => 'activate',
        ])->assertOk();
        $challengeMsg2 = "ENCRYPT-PLATFORM-CHALLENGE-V1\x00{$ch2->json('challenge_id')}\x00{$ch2->json('nonce_b64')}\x00{$env['releaseId']}\x00{$env['project']->id}";
        $sig2 = base64_encode(sodium_crypto_sign_detached($challengeMsg2, base64_decode($env['clientAuth']['private_key_b64'])));

        $act = $this->postJson('/api/v1/runtime/activate', [
            'license_key' => $env['keyData']['plaintext'],
            'challenge_id' => $ch2->json('challenge_id'),
            'nonce_b64' => $ch2->json('nonce_b64'),
            'installation' => [
                'hostname' => 'vps-01',
                'os' => 'ubuntu-24.04',
                'arch' => 'amd64',
                'auth_pubkey_ed25519_b64' => $env['clientAuth']['public_key_b64'],
                'seal_pubkey_x25519_b64' => $env['clientSeal']['public_key_b64'],
                'runtime_version' => '0.1.0',
                'signature_b64' => $sig2,
            ],
            'release' => [
                'project_id' => $env['project']->id,
                'release_id' => $env['releaseId'],
                'sequence_number' => 1,
                'archive_sha256_hex' => $env['archiveHash'],
                'ciphertext_sha256_hex' => $env['ciphertextHash'],
            ],
        ])->assertOk();

        $rnCh = $this->postJson('/api/v1/runtime/challenge', [
            'installation_fingerprint' => $env['fingerprint'],
            'purpose' => 'renew',
        ])->assertOk();
        $rnMsg = "ENCRYPT-PLATFORM-CHALLENGE-V1\x00{$rnCh->json('challenge_id')}\x00{$rnCh->json('nonce_b64')}\x00{$env['releaseId']}\x00{$env['project']->id}";
        $rnSig = base64_encode(sodium_crypto_sign_detached($rnMsg, base64_decode($env['clientAuth']['private_key_b64'])));

        $this->postJson('/api/v1/runtime/leases/renew', [
            'installation_id' => $act->json('installation_id'),
            'challenge_id' => $rnCh->json('challenge_id'),
            'nonce_b64' => $rnCh->json('nonce_b64'),
            'signature_b64' => $rnSig,
            'release' => [
                'project_id' => $env['project']->id,
                'release_id' => $env['releaseId'],
                'sequence_number' => 1,
                'archive_sha256_hex' => $env['archiveHash'],
                'ciphertext_sha256_hex' => str_repeat('d', 64),
            ],
        ])->assertStatus(403)->assertJsonPath('error.code', 'ARTIFACT_DIGEST_MISMATCH');
    }

    public function test_invalid_manifest_is_rejected_with_standard_api_error(): void
    {
        $env = $this->seedEnvironment();

        $badManifest = $env['manifest'];
        $badManifest['unexpected_field'] = 'nope';
        unset($badManifest['encryption']);

        $sig = $env['crypto']->signCanonicalJson(
            "ENCRYPT-PLATFORM-MANIFEST-V1\x00",
            CanonicalJson::encode($badManifest),
            base64_decode($env['devSign']['private_key_b64']),
        );

        $this->withHeaders(['Authorization' => "Bearer {$env['devToken']}"])
            ->postJson('/api/v1/dev/releases', [
                'manifest' => $badManifest,
                'manifest_signature_b64' => $sig,
            ])
            ->assertStatus(400)
            ->assertJsonPath('error.code', 'INVALID_REQUEST')
            ->assertJsonStructure(['error' => ['code', 'message', 'request_id', 'details' => ['errors']]]);
    }

    public function test_manifest_validator_distinguishes_empty_json_object_from_array(): void
    {
        $env = $this->seedEnvironment();

        $postRawRelease = function (object $manifestObj) use ($env) {
            $sig = $env['crypto']->signCanonicalJson(
                "ENCRYPT-PLATFORM-MANIFEST-V1\x00",
                CanonicalJson::encode($manifestObj),
                base64_decode($env['devSign']['private_key_b64']),
            );
            $rawBody = json_encode([
                'manifest' => $manifestObj,
                'manifest_signature_b64' => $sig,
            ], JSON_UNESCAPED_SLASHES | JSON_THROW_ON_ERROR);

            return $this->call(
                'POST',
                '/api/v1/dev/releases',
                [],
                [],
                [],
                [
                    'CONTENT_TYPE' => 'application/json',
                    'HTTP_ACCEPT' => 'application/json',
                    'HTTP_AUTHORIZATION' => "Bearer {$env['devToken']}",
                ],
                $rawBody,
            );
        };

        $makeManifest = function (int $sequence, string $version) use ($env): \stdClass {
            $obj = json_decode(json_encode($env['manifest'], JSON_THROW_ON_ERROR), false, 64, JSON_THROW_ON_ERROR);
            $obj->release_id = (string) Str::uuid();
            $obj->sequence_number = $sequence;
            $obj->release_version = $version;

            return $obj;
        };

        // Empty JSON object metadata: {} must be accepted.
        $emptyObjManifest = $makeManifest(2, '1.0.1');
        $emptyObjManifest->metadata = new \stdClass;
        $postRawRelease($emptyObjManifest)->assertCreated();

        // Schema-valid metadata object with allow_secrets must be accepted.
        $validMetaManifest = $makeManifest(3, '1.0.2');
        $validMetaManifest->metadata = (object) [
            'allow_secrets' => true,
            'security_warnings' => ['secret_file_checks_bypassed'],
        ];
        $postRawRelease($validMetaManifest)->assertCreated();

        // Empty JSON array metadata: [] must be rejected.
        $emptyArrMeta = $makeManifest(4, '1.0.3');
        $emptyArrMeta->metadata = [];
        $resEmptyArr = $postRawRelease($emptyArrMeta)
            ->assertStatus(400)
            ->assertJsonPath('error.code', 'INVALID_REQUEST');
        $this->assertContains('manifest.metadata must be a JSON object.', $resEmptyArr->json('error.details.errors'));

        // Non-empty JSON array metadata: [1, 2] must be rejected.
        $numArrMeta = $makeManifest(5, '1.0.4');
        $numArrMeta->metadata = [1, 2];
        $resNumArr = $postRawRelease($numArrMeta)
            ->assertStatus(400)
            ->assertJsonPath('error.code', 'INVALID_REQUEST');
        $this->assertContains('manifest.metadata must be a JSON object.', $resNumArr->json('error.details.errors'));

        // Other schema object field encoded as [] must also be rejected.
        $arrApp = $makeManifest(6, '1.0.5');
        $arrApp->app = [];
        $resArrApp = $postRawRelease($arrApp)
            ->assertStatus(400)
            ->assertJsonPath('error.code', 'INVALID_REQUEST');
        $this->assertContains('manifest.app must be a JSON object.', $resArrApp->json('error.details.errors'));

        // Malformed JSON request body must return standard INVALID_REQUEST.
        $this->call(
            'POST',
            '/api/v1/dev/releases',
            [],
            [],
            [],
            [
                'CONTENT_TYPE' => 'application/json',
                'HTTP_ACCEPT' => 'application/json',
                'HTTP_AUTHORIZATION' => "Bearer {$env['devToken']}",
            ],
            '{bad',
        )->assertStatus(400)->assertJsonPath('error.code', 'INVALID_REQUEST');
    }
}
