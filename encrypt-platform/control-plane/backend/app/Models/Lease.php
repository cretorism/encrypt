<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasVersion4Uuids as HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class Lease extends Model
{
    use HasUuids;

    public const UPDATED_AT = null;

    protected $fillable = [
        'id',
        'license_id',
        'installation_id',
        'release_id',
        'issued_at',
        'renew_after',
        'expires_at',
        'grace_period_seconds',
        'signing_key_id',
        'signature_b64',
        'status',
        'created_at',
    ];

    protected function casts(): array
    {
        return [
            'issued_at' => 'datetime',
            'renew_after' => 'datetime',
            'expires_at' => 'datetime',
            'grace_period_seconds' => 'integer',
            'created_at' => 'datetime',
        ];
    }

    public function license(): BelongsTo
    {
        return $this->belongsTo(License::class);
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
