<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasVersion4Uuids as HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;
use Illuminate\Database\Eloquent\Relations\HasOne;

class Release extends Model
{
    use HasUuids;

    public const UPDATED_AT = null;

    protected $fillable = [
        'id',
        'project_id',
        'version',
        'sequence_number',
        'spec_version',
        'manifest_json',
        'manifest_signature_b64',
        'signing_key_id',
        'archive_sha256_hex',
        'archive_size_bytes',
        'status',
        'created_by_user_id',
        'created_at',
        'revoked_at',
    ];

    protected function casts(): array
    {
        return [
            'sequence_number' => 'integer',
            'archive_size_bytes' => 'integer',
            'created_at' => 'datetime',
            'revoked_at' => 'datetime',
        ];
    }

    public function project(): BelongsTo
    {
        return $this->belongsTo(Project::class);
    }

    public function releaseKey(): HasOne
    {
        return $this->hasOne(ReleaseKey::class, 'release_id');
    }

    public function signingKey(): BelongsTo
    {
        return $this->belongsTo(SigningKey::class, 'signing_key_id', 'key_id');
    }
}
