<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasVersion4Uuids as HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasMany;

class License extends Model
{
    use HasUuids;

    protected $fillable = [
        'project_id',
        'client_id',
        'label',
        'key_prefix',
        'key_hash_sha256',
        'status',
        'expires_at',
        'lease_ttl_seconds',
        'grace_period_seconds',
        'max_installations',
        'min_sequence_number',
        'features_json',
        'revoked_at',
    ];

    protected $hidden = [
        'key_hash_sha256',
    ];

    protected function casts(): array
    {
        return [
            'expires_at' => 'datetime',
            'revoked_at' => 'datetime',
            'lease_ttl_seconds' => 'integer',
            'grace_period_seconds' => 'integer',
            'max_installations' => 'integer',
            'min_sequence_number' => 'integer',
        ];
    }

    public function project(): BelongsTo
    {
        return $this->belongsTo(Project::class);
    }

    public function client(): BelongsTo
    {
        return $this->belongsTo(Client::class);
    }

    public function installations(): HasMany
    {
        return $this->hasMany(Installation::class);
    }

    public function leases(): HasMany
    {
        return $this->hasMany(Lease::class);
    }

    public function isExpired(): bool
    {
        return $this->expires_at !== null && $this->expires_at->isPast();
    }

    public function features(): array
    {
        $decoded = json_decode($this->features_json ?: '[]', true);

        return is_array($decoded) ? array_values($decoded) : [];
    }
}
