<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('licenses', function (Blueprint $table) {
            $table->uuid('id')->primary();
            $table->uuid('project_id');
            $table->uuid('client_id');
            $table->string('label', 120);
            $table->string('key_prefix', 16);
            $table->char('key_hash_sha256', 64)->unique();
            $table->string('status', 32)->default('active'); // active | suspended | revoked | expired
            $table->timestamp('expires_at')->nullable();
            $table->unsignedInteger('lease_ttl_seconds')->default(1209600);
            $table->unsignedInteger('grace_period_seconds')->default(86400);
            $table->unsignedInteger('max_installations')->default(1);
            $table->unsignedInteger('min_sequence_number')->default(1);
            $table->text('features_json');
            $table->timestamps();
            $table->timestamp('revoked_at')->nullable();

            $table->foreign('project_id')->references('id')->on('projects');
            $table->foreign('client_id')->references('id')->on('clients');
            $table->index(['project_id', 'status']);
            $table->index(['client_id', 'status']);
        });

        Schema::create('installations', function (Blueprint $table) {
            $table->uuid('id')->primary();
            $table->uuid('license_id');
            $table->string('hostname', 190);
            $table->string('os_info', 120);
            $table->string('arch', 32);
            $table->char('fingerprint_hash', 64);
            $table->string('auth_pubkey_ed25519_b64', 64);
            $table->string('seal_pubkey_x25519_b64', 64);
            $table->string('runtime_version', 32);
            $table->string('status', 32)->default('active'); // active | revoked
            $table->string('last_ip', 64)->nullable();
            $table->timestamp('last_seen_at')->nullable();
            $table->timestamp('created_at');
            $table->timestamp('revoked_at')->nullable();

            $table->foreign('license_id')->references('id')->on('licenses');
            $table->index(['license_id', 'status']);
            $table->index('fingerprint_hash');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('installations');
        Schema::dropIfExists('licenses');
    }
};
