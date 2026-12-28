<?php

namespace App\Http\Controllers\Api\V1\Admin;

use App\Models\Project;
use App\Services\AuditLogger;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class ProjectController
{
    public function __construct(
        private readonly AuditLogger $audit,
    ) {}

    public function index(Request $request): JsonResponse
    {
        $query = Project::query()->withCount(['releases', 'licenses']);

        if ($status = $request->query('status')) {
            $query->where('status', (string) $status);
        }

        return response()->json($query->orderByDesc('created_at')->paginate(25));
    }

    public function store(Request $request): JsonResponse
    {
        $data = $request->validate([
            'slug' => ['required', 'string', 'regex:/^[a-z0-9][a-z0-9-]{1,62}$/', 'unique:projects,slug'],
            'name' => ['required', 'string', 'max:120'],
            'framework' => ['nullable', 'string', 'in:laravel'],
            'default_php_version' => ['nullable', 'string', 'regex:/^[0-9]+\.[0-9]+$/'],
            'default_tmpfs_mb' => ['nullable', 'integer', 'min:64', 'max:4096'],
            'description' => ['nullable', 'string', 'max:2000'],
        ]);

        $project = Project::create([
            'slug' => $data['slug'],
            'name' => $data['name'],
            'framework' => $data['framework'] ?? 'laravel',
            'default_php_version' => $data['default_php_version'] ?? '8.3',
            'default_tmpfs_mb' => $data['default_tmpfs_mb'] ?? 512,
            'description' => $data['description'] ?? null,
            'status' => 'active',
        ]);

        $this->audit->record('user', $request->user()->id, 'project.created', 'project', $project->id, [
            'slug' => $project->slug,
        ], $request);

        return response()->json(['data' => $project], 201);
    }

    public function show(Project $project): JsonResponse
    {
        $project->loadCount(['releases', 'licenses']);

        return response()->json(['data' => $project]);
    }

    public function update(Request $request, Project $project): JsonResponse
    {
        $data = $request->validate([
            'name' => ['sometimes', 'string', 'max:120'],
            'default_php_version' => ['sometimes', 'string', 'regex:/^[0-9]+\.[0-9]+$/'],
            'default_tmpfs_mb' => ['sometimes', 'integer', 'min:64', 'max:4096'],
            'description' => ['nullable', 'string', 'max:2000'],
            'status' => ['sometimes', 'in:active,archived'],
        ]);

        $project->fill($data)->save();

        $this->audit->record('user', $request->user()->id, 'project.updated', 'project', $project->id, [
            'fields' => array_keys($data),
        ], $request);

        return response()->json(['data' => $project]);
    }

    public function destroy(Request $request, Project $project): JsonResponse
    {
        $project->update(['status' => 'archived']);

        $this->audit->record('user', $request->user()->id, 'project.archived', 'project', $project->id, [], $request);

        return response()->json(['data' => $project]);
    }
}
