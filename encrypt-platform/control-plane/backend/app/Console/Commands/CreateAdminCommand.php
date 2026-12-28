<?php

namespace App\Console\Commands;

use App\Models\User;
use Illuminate\Console\Command;
use Illuminate\Support\Facades\Validator;

class CreateAdminCommand extends Command
{
    protected $signature = 'encrypt:create-admin
                            {--name= : Display name}
                            {--email= : Login email}
                            {--role=owner : Role (owner|admin|operator|viewer)}';

    protected $description = 'Create a control plane operator/admin user interactively (no hardcoded passwords).';

    public function handle(): int
    {
        $name = (string) ($this->option('name') ?: $this->ask('Name'));
        $email = strtolower((string) ($this->option('email') ?: $this->ask('Email')));
        $role = (string) $this->option('role');
        $password = (string) $this->secret('Password (min 12 chars)');
        $confirm = (string) $this->secret('Confirm password');

        if ($password !== $confirm) {
            $this->error('Passwords do not match.');

            return self::FAILURE;
        }

        $validator = Validator::make(
            ['name' => $name, 'email' => $email, 'role' => $role, 'password' => $password],
            [
                'name' => ['required', 'string', 'max:120'],
                'email' => ['required', 'email', 'max:190', 'unique:users,email'],
                'role' => ['required', 'in:owner,admin,operator,viewer'],
                'password' => ['required', 'string', 'min:12'],
            ],
        );

        if ($validator->fails()) {
            foreach ($validator->errors()->all() as $error) {
                $this->error($error);
            }

            return self::FAILURE;
        }

        $user = User::create([
            'name' => $name,
            'email' => $email,
            'role' => $role,
            'password' => $password,
            'is_active' => true,
        ]);

        $this->info("Created {$user->role} user: {$user->email} ({$user->id})");

        return self::SUCCESS;
    }
}
