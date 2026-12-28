<?php

namespace App\Http\Controllers\Api\V1\Admin;

use App\Models\Client;
use App\Services\AuditLogger;
use Illuminate\Http\JsonResponse;
use Illuminate\Http\Request;

class ClientController
{
    public function __construct(
        private readonly AuditLogger $audit,
    ) {}

    public function index(Request $request): JsonResponse
    {
        $query = Client::query()->withCount('licenses');

        if ($search = $request->query('search')) {
            $term = '%'.addcslashes((string) $search, '%_\\').'%';
            $query->where(function ($q) use ($term) {
                $q->where('name', 'like', $term)
                    ->orWhere('company', 'like', $term)
                    ->orWhere('contact_email', 'like', $term);
            });
        }

        return response()->json($query->orderByDesc('created_at')->paginate(25));
    }

    public function store(Request $request): JsonResponse
    {
        $data = $request->validate([
            'name' => ['required', 'string', 'max:150'],
            'company' => ['nullable', 'string', 'max:150'],
            'contact_email' => ['required', 'email', 'max:190'],
            'notes' => ['nullable', 'string', 'max:2000'],
        ]);

        $client = Client::create([...$data, 'status' => 'active']);

        $this->audit->record('user', $request->user()->id, 'client.created', 'client', $client->id, [
            'name' => $client->name,
        ], $request);

        return response()->json(['data' => $client], 201);
    }

    public function show(Client $client): JsonResponse
    {
        $client->load(['licenses' => fn ($q) => $q->with('project:id,slug,name')->latest()]);

        return response()->json(['data' => $client]);
    }

    public function update(Request $request, Client $client): JsonResponse
    {
        $data = $request->validate([
            'name' => ['sometimes', 'string', 'max:150'],
            'company' => ['nullable', 'string', 'max:150'],
            'contact_email' => ['sometimes', 'email', 'max:190'],
            'notes' => ['nullable', 'string', 'max:2000'],
            'status' => ['sometimes', 'in:active,inactive'],
        ]);

        $client->fill($data)->save();

        $this->audit->record('user', $request->user()->id, 'client.updated', 'client', $client->id, [
            'fields' => array_keys($data),
        ], $request);

        return response()->json(['data' => $client]);
    }
}
