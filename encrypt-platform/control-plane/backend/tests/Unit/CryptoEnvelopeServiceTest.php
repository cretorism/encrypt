<?php

namespace Tests\Unit;

use App\Services\CanonicalJson;
use App\Services\CryptoEnvelopeService;
use App\Services\LicenseKeyService;
use RuntimeException;
use Tests\TestCase;

class CryptoEnvelopeServiceTest extends TestCase
{
    public function test_canonical_json_sorts_object_keys_recursively(): void
    {
        $a = CanonicalJson::encode(['z' => 1, 'a' => ['d' => 2, 'b' => 3]]);
        $b = CanonicalJson::encode(['a' => ['b' => 3, 'd' => 2], 'z' => 1]);

        $this->assertSame($a, $b);
        $this->assertSame('{"a":{"b":3,"d":2},"z":1}', $a);
    }

    public function test_ed25519_domain_separated_sign_and_verify(): void
    {
        $crypto = new CryptoEnvelopeService;
        $kp = $crypto->generateEd25519Keypair();
        $jcs = CanonicalJson::encode(['release_id' => '11111111-1111-4111-8111-111111111111', 'sequence_number' => 1]);

        $sig = $crypto->signCanonicalJson("ENCRYPT-PLATFORM-MANIFEST-V1\x00", $jcs, base64_decode($kp['private_key_b64']));

        $this->assertTrue($crypto->verifyCanonicalJson("ENCRYPT-PLATFORM-MANIFEST-V1\x00", $jcs, $sig, $kp['public_key_b64']));
        // Wrong domain must fail
        $this->assertFalse($crypto->verifyCanonicalJson("ENCRYPT-PLATFORM-LEASE-V1\x00", $jcs, $sig, $kp['public_key_b64']));
    }

    public function test_x25519_envelope_round_trip_and_aad_binding(): void
    {
        $crypto = new CryptoEnvelopeService;
        $serverKek = $crypto->generateX25519Keypair();
        $clientSeal = $crypto->generateX25519Keypair();
        $dek = random_bytes(32);

        $releaseAad = $crypto->releaseEnvelopeAad('proj-1', 'rel-1', 'kek-1');
        $sealedForServer = $crypto->sealDek($serverKek['public_key_b64'], $dek, $releaseAad);

        $unwrappedByServer = $crypto->openDek(
            base64_decode($serverKek['private_key_b64']),
            base64_decode($serverKek['public_key_b64']),
            $sealedForServer['ephemeral_pubkey_b64'],
            $sealedForServer['wrapped_dek_b64'],
            $releaseAad,
        );
        $this->assertSame($dek, $unwrappedByServer);

        $leaseAad = $crypto->leaseEnvelopeAad('lease-1', 'rel-1', 'inst-1', '2027-01-11T00:00:00Z');
        $sealedForClient = $crypto->sealDek($clientSeal['public_key_b64'], $unwrappedByServer, $leaseAad);

        $unwrappedByClient = $crypto->openDek(
            base64_decode($clientSeal['private_key_b64']),
            base64_decode($clientSeal['public_key_b64']),
            $sealedForClient['ephemeral_pubkey_b64'],
            $sealedForClient['wrapped_dek_b64'],
            $leaseAad,
        );
        $this->assertSame($dek, $unwrappedByClient);

        $this->expectException(RuntimeException::class);
        $crypto->openDek(
            base64_decode($clientSeal['private_key_b64']),
            base64_decode($clientSeal['public_key_b64']),
            $sealedForClient['ephemeral_pubkey_b64'],
            $sealedForClient['wrapped_dek_b64'],
            'WRONG-AAD',
        );
    }

    public function test_license_key_generation_and_hash_matching(): void
    {
        $service = new LicenseKeyService;
        $key = $service->generate();

        $this->assertStringStartsWith('ENC-', $key['plaintext']);
        $this->assertTrue($service->matches(strtolower($key['plaintext']), $key['hash_sha256']));
        $this->assertFalse($service->matches('ENC-WRONG-KEY', $key['hash_sha256']));
    }
}
