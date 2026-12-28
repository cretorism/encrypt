<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasVersion4Uuids as HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;
use Illuminate\Database\Eloquent\Relations\HasOne;

class Installation extends Model
{
    use HasUuids;

    public const UPDATED_AT = null;

    protected $fillable = [
        'license_id',
        'hostname',
        'os_info',
        'arch',
        'fingerprint_hash',
        'auth_pubkey_ed25519_b64',
        'seal_pubkey_x25519_b64',
        'runtime_version',
        'status',
        'last_ip',
        'last_seen_at',
        'created_at',
        'revoked_at',
    ];

    protected function casts(): array
    {
        return [
            'last_seen_at' => 'datetime',
            'created_at' => 'datetime',
            'revoked_at' => 'datetime',
        ];
    }

    public function license(): BelongsTo
    {
        return $this->belongsTo(License::class);
    }

    public function leases(): HasMany
    {
        return $this->hasMany(Lease::class);
    }

    public function deployment(): HasOne
    {
        return $this->hasOne(Deployment::class);
    }
}
