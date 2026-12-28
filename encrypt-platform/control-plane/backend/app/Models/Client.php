<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasVersion4Uuids as HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;

class Client extends Model
{
    use HasUuids;

    protected $fillable = [
        'name',
        'company',
        'contact_email',
        'notes',
        'status',
    ];

    public function licenses(): HasMany
    {
        return $this->hasMany(License::class);
    }
}
