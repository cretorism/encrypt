<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('leases', function (Blueprint $table) {
            $table->uuid('id')->primary();
            $table->uuid('license_id');
            $table->uuid('installation_id');
            $table->uuid('release_id');
            $table->timestamp('issued_at');
            $table->timestamp('renew_after');
            $table->timestamp('expires_at');
            $table->unsignedInteger('grace_period_seconds')->default(86400);
            $table->string('signing_key_id', 64);
            $table->string('signature_b64', 128);
            $table->string('status', 32)->default('active'); // active | superseded | revoked | expired
            $table->timestamp('created_at');

            $table->foreign('license_id')->references('id')->on('licenses');
            $table->foreign('installation_id')->references('id')->on('installations');
            $table->foreign('release_id')->references('id')->on('releases');
            $table->foreign('signing_key_id')->references('key_id')->on('signing_keys');
            $table->index(['installation_id', 'status', 'expires_at']);
        });

        Schema::create('deployments', function (Blueprint $table) {
            $table->uuid('id')->primary();
            $table->uuid('installation_id');
            $table->uuid('release_id');
            $table->string('state', 32)->default('starting'); // starting | running | degraded | stopping | stopped | revoked
            $table->string('listen_addr', 64)->default('127.0.0.1:18080');
            $table->unsignedBigInteger('uptime_seconds')->default(0);
            $table->timestamp('last_heartbeat_at')->nullable();
            $table->string('last_error_code', 64)->nullable();
            $table->timestamps();

            $table->foreign('installation_id')->references('id')->on('installations');
            $table->foreign('release_id')->references('id')->on('releases');
            $table->unique(['installation_id']);
        });

        Schema::create('challenges', function (Blueprint $table) {
            $table->uuid('id')->primary();
            $table->string('nonce_b64', 64)->unique();
            $table->string('installation_fingerprint', 128);
            $table->string('purpose', 32); // activate | renew | heartbeat
            $table->timestamp('expires_at')->index();
            $table->timestamp('consumed_at')->nullable();
            $table->timestamp('created_at');
        });

        Schema::create('audit_logs', function (Blueprint $table) {
            $table->uuid('id')->primary();
            $table->string('actor_type', 32); // user | cli | runtime | system
            $table->uuid('actor_id')->nullable();
            $table->string('action', 96);
            $table->string('resource_type', 64);
            $table->uuid('resource_id')->nullable();
            $table->string('ip_address', 64)->nullable();
            $table->text('metadata_json');
            $table->timestamp('created_at')->index();

            $table->index(['resource_type', 'resource_id']);
            $table->index(['actor_type', 'actor_id']);
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('audit_logs');
        Schema::dropIfExists('challenges');
        Schema::dropIfExists('deployments');
        Schema::dropIfExists('leases');
    }
};
