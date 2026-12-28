<?php

namespace App\Console\Commands;

use App\Models\Challenge;
use Illuminate\Console\Command;

class PruneChallengesCommand extends Command
{
    protected $signature = 'encrypt:prune-challenges';

    protected $description = 'Delete expired or consumed runtime challenge nonces older than 24 hours.';

    public function handle(): int
    {
        $cutoff = now()->utc()->subDay();
        $deleted = Challenge::where('expires_at', '<', $cutoff)->delete();

        $this->info("Pruned {$deleted} expired challenge record(s).");

        return self::SUCCESS;
    }
}
