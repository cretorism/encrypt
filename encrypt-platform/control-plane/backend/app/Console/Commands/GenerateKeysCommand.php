<?php

namespace App\Console\Commands;

use App\Models\SigningKey;
use App\Services\CryptoEnvelopeService;
use Illuminate\Console\Command;

class GenerateKeysCommand extends Command
{
    protected $signature = 'encrypt:keygen
                            {--dir=/etc/encrypt-control-plane/keys : Target directory for private keys (0700)}
                            {--label=Primary DietPi Control Plane : Human-readable label}';

    protected $description = 'Generate Server X25519 KEK and Licensing Ed25519 keypairs and register public keys.';

    public function handle(CryptoEnvelopeService $crypto): int
    {
        $dir = rtrim((string) $this->option('dir'), '/');
        $label = (string) $this->option('label');
        $suffix = now()->utc()->format('Ym').'-'.substr(bin2hex(random_bytes(3)), 0, 6);

        if (! is_dir($dir) && ! mkdir($dir, 0700, true)) {
            $this->error("Failed to create key directory: {$dir}");

            return self::FAILURE;
        }

        $kekId = "server-kek-{$suffix}";
        $licId = "lic-ed25519-{$suffix}";

        $kek = $crypto->generateX25519Keypair();
        $lic = $crypto->generateEd25519Keypair();

        $kekPath = "{$dir}/server_kek_x25519.key";
        $licPath = "{$dir}/licensing_ed25519.key";

        if (file_exists($kekPath) || file_exists($licPath)) {
            $this->error('Key files already exist in target directory. Refusing to overwrite.');

            return self::FAILURE;
        }

        file_put_contents($kekPath, $kek['private_key_b64']."\n");
        chmod($kekPath, 0400);

        file_put_contents($licPath, $lic['private_key_b64']."\n");
        chmod($licPath, 0400);

        SigningKey::create([
            'key_id' => $kekId,
            'purpose' => 'server_kek',
            'algorithm' => 'X25519',
            'public_key_b64' => $kek['public_key_b64'],
            'label' => "{$label} (KEK)",
            'status' => 'active',
            'created_at' => now()->utc(),
        ]);

        SigningKey::create([
            'key_id' => $licId,
            'purpose' => 'licensing_signing',
            'algorithm' => 'Ed25519',
            'public_key_b64' => $lic['public_key_b64'],
            'label' => "{$label} (Licensing Signing)",
            'status' => 'active',
            'created_at' => now()->utc(),
        ]);

        $this->info('Generated keypairs and registered public keys in signing_keys.');
        $this->line('Add the following to your .env (do NOT commit .env or key files):');
        $this->line("ENCRYPT_SERVER_KEK_ID={$kekId}");
        $this->line("ENCRYPT_SERVER_KEK_PRIVATE_KEY_PATH={$kekPath}");
        $this->line("ENCRYPT_LICENSING_KEY_ID={$licId}");
        $this->line("ENCRYPT_LICENSING_PRIVATE_KEY_PATH={$licPath}");

        return self::SUCCESS;
    }
}
