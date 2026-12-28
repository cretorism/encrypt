<?php

namespace App\Services;

use App\Models\SigningKey;
use RuntimeException;

class TrustBundleService
{
    public function __construct(
        private readonly CryptoEnvelopeService $crypto,
    ) {}

    public function buildSignedBundle(): array
    {
        $mapKey = fn (SigningKey $key) => [
            'key_id' => $key->key_id,
            'algorithm' => $key->algorithm,
            'public_key_b64' => $key->public_key_b64,
            'status' => $key->status,
        ];

        $bundle = [
            'generated_at' => now()->utc()->format('Y-m-d\TH:i:s\Z'),
            'licensing_signing_keys' => SigningKey::where('purpose', 'licensing_signing')->orderBy('created_at')->get()->map($mapKey)->values()->all(),
            'release_signing_keys' => SigningKey::where('purpose', 'release_signing')->orderBy('created_at')->get()->map($mapKey)->values()->all(),
            'server_keks' => SigningKey::where('purpose', 'server_kek')->orderBy('created_at')->get()->map($mapKey)->values()->all(),
        ];

        $signingKeyId = (string) config('encrypt.licensing_key_id');
        $privPath = (string) config('encrypt.licensing_private_key_path');
        if ($signingKeyId === '' || ! is_readable($privPath)) {
            throw new RuntimeException('Licensing signing key is not configured.');
        }

        $priv = $this->crypto->loadPrivateKey($privPath, 64);
        try {
            $jcs = CanonicalJson::encode($bundle);
            $sig = $this->crypto->signCanonicalJson(
                (string) config('encrypt.domains.trust'),
                $jcs,
                $priv,
            );
        } finally {
            sodium_memzero($priv);
        }

        return [
            'bundle' => $bundle,
            'signing_key_id' => $signingKeyId,
            'signature_b64' => $sig,
        ];
    }
}
