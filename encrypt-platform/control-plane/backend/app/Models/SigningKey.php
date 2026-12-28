<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasVersion4Uuids as HasUuids;
use Illuminate\Database\Eloquent\Model;

class SigningKey extends Model
{
    use HasUuids;

    public const UPDATED_AT = null;

    protected $fillable = [
        'key_id',
        'purpose',
        'algorithm',
        'public_key_b64',
        'label',
        'status',
        'created_at',
        'revoked_at',
    ];

    protected function casts(): array
    {
        return [
            'created_at' => 'datetime',
            'revoked_at' => 'datetime',
        ];
    }
}
