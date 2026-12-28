<?php

namespace App\Models;

use Illuminate\Database\Eloquent\Concerns\HasVersion4Uuids as HasUuids;
use Illuminate\Database\Eloquent\Model;
use Illuminate\Database\Eloquent\Relations\HasMany;

class Project extends Model
{
    use HasUuids;

    protected $fillable = [
        'slug',
        'name',
        'framework',
        'default_php_version',
        'default_tmpfs_mb',
        'description',
        'status',
    ];

    protected function casts(): array
    {
        return [
            'default_tmpfs_mb' => 'integer',
        ];
    }

    public function releases(): HasMany
    {
        return $this->hasMany(Release::class);
    }

    public function licenses(): HasMany
    {
        return $this->hasMany(License::class);
    }
}
