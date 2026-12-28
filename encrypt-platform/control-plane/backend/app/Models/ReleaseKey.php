<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\BelongsTo;

class ReleaseKey extends Model
{
    public const UPDATED_AT = null;

    protected $primaryKey = 'release_id';

    public $incrementing = false;

    protected $keyType = 'string';

    protected $fillable = [
        'release_id',
        'server_kek_id',
        'scheme',
        'ephemeral_pubkey_b64',
        'wrapped_dek_b64',
        'created_at',
    ];

    // Never expose sealed DEK envelope fields via accidental model serialization.
    protected $hidden = [
        'ephemeral_pubkey_b64',
        'wrapped_dek_b64',
    ];

    protected function casts(): array
    {
        return [
            'created_at' => 'datetime',
        ];
    }

    public function release(): BelongsTo
    {
        return $this->belongsTo(Release::class);
    }
}
