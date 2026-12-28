<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('projects', function (Blueprint $table) {
            $table->uuid('id')->primary();
            $table->string('slug', 64)->unique();
            $table->string('name', 120);
            $table->string('framework', 32)->default('laravel');
            $table->string('default_php_version', 16)->default('8.3');
            $table->unsignedInteger('default_tmpfs_mb')->default(512);
            $table->text('description')->nullable();
            $table->string('status', 32)->default('active'); // active | archived
            $table->timestamps();
        });

        Schema::create('clients', function (Blueprint $table) {
            $table->uuid('id')->primary();
            $table->string('name', 150);
            $table->string('company', 150)->nullable();
            $table->string('contact_email', 190);
            $table->text('notes')->nullable();
            $table->string('status', 32)->default('active'); // active | inactive
            $table->timestamps();
        });

        Schema::create('signing_keys', function (Blueprint $table) {
            $table->uuid('id')->primary();
            $table->string('key_id', 64)->unique();
            $table->string('purpose', 32); // release_signing | licensing_signing | server_kek
            $table->string('algorithm', 16); // Ed25519 | X25519
            $table->string('public_key_b64', 128);
            $table->string('label', 120);
            $table->string('status', 32)->default('active'); // active | deprecated | revoked
            $table->timestamp('created_at');
            $table->timestamp('revoked_at')->nullable();
            $table->index(['purpose', 'status']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('signing_keys');
        Schema::dropIfExists('clients');
        Schema::dropIfExists('projects');
    }
};
