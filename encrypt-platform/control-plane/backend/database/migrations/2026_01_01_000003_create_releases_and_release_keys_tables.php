<?php

use Illuminate\Database\Migrations\Migration;
use Illuminate\Database\Schema\Blueprint;
use Illuminate\Support\Facades\Schema;

return new class extends Migration
{
    public function up(): void
    {
        Schema::create('releases', function (Blueprint $table) {
            $table->uuid('id')->primary();
            $table->uuid('project_id');
            $table->string('version', 64);
            $table->unsignedInteger('sequence_number');
            $table->string('spec_version', 16)->default('1.0');
            $table->text('manifest_json');
            $table->string('manifest_signature_b64', 128);
            $table->string('signing_key_id', 64);
            $table->char('archive_sha256_hex', 64);
            $table->unsignedBigInteger('archive_size_bytes');
            $table->string('status', 32)->default('active'); // active | deprecated | revoked
            $table->uuid('created_by_user_id')->nullable();
            $table->timestamp('created_at');
            $table->timestamp('revoked_at')->nullable();

            $table->foreign('project_id')->references('id')->on('projects');
            $table->foreign('signing_key_id')->references('key_id')->on('signing_keys');
            $table->foreign('created_by_user_id')->references('id')->on('users')->nullOnDelete();
            $table->unique(['project_id', 'sequence_number']);
            $table->unique(['project_id', 'version']);
        });

        Schema::create('release_keys', function (Blueprint $table) {
            $table->uuid('release_id')->primary();
            $table->string('server_kek_id', 64);
            $table->string('scheme', 64)->default('X25519-HKDF-SHA256-AES-256-GCM');
            $table->string('ephemeral_pubkey_b64', 64);
            $table->string('wrapped_dek_b64', 160);
            $table->timestamp('created_at');

            $table->foreign('release_id')->references('id')->on('releases')->cascadeOnDelete();
            $table->foreign('server_kek_id')->references('key_id')->on('signing_keys');
        });
    }

    public function down(): void
    {
        Schema::dropIfExists('release_keys');
        Schema::dropIfExists('releases');
    }
};
