<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasVersion4Uuids as HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class Deployment extends Model
{
    use HasUuids;

    protected $fillable = [
        'installation_id',
        'release_id',
        'state',
        'listen_addr',
        'uptime_seconds',
        'last_heartbeat_at',
        'last_error_code',
    ];

    protected function casts(): array
    {
        return [
            'uptime_seconds' => 'integer',
            'last_heartbeat_at' => 'datetime',
        ];
    }

    public function installation(): BelongsTo
    {
        return $this->belongsTo(Installation::class);
    }

    public function release(): BelongsTo
    {
        return $this->belongsTo(Release::class);
    }
}
