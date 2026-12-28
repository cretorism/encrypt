import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { Plus } from 'lucide-react';
import { ControlPlaneApiClient } from '../lib/api';
import { canOperate, formatDateTime, formatDurationDays } from '../lib/format';
import type {
  ClientRecord,
  IssuedLicenseResponse,
  LicenseRecord,
  Paginated,
  ProjectRecord,
  UserRole,
} from '../types/api';
import {
  EmptyState,
  ErrorNotice,
  Modal,
  PageHeader,
  Pagination,
  SecretOnceModal,
  SkeletonRows,
  StatusText,
} from '../components/ui';

interface LicensesPageProps {
  api: ControlPlaneApiClient;
  role: UserRole;
}

const STATUS_FILTERS = ['all', 'active', 'suspended', 'revoked', 'expired'] as const;

export function LicensesPage({ api, role }: LicensesPageProps) {
  const [data, setData] = useState<Paginated<LicenseRecord> | null>(null);
  const [statusFilter, setStatusFilter] = useState<string>('all');
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [showCreate, setShowCreate] = useState(false);
  const [projects, setProjects] = useState<ProjectRecord[]>([]);
  const [clients, setClients] = useState<ClientRecord[]>([]);
  const [projectId, setProjectId] = useState('');
  const [clientId, setClientId] = useState('');
  const [label, setLabel] = useState('');
  const [maxInstallations, setMaxInstallations] = useState(1);
  const [minSequence, setMinSequence] = useState(1);
  const [leaseDays, setLeaseDays] = useState(14);
  const [expiresAt, setExpiresAt] = useState('');
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const [issuedSecret, setIssuedSecret] = useState<{ key: string; notice: string } | null>(null);

  const isOperator = canOperate(role);

  const load = useCallback(async (targetPage = page, status = statusFilter) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.request<Paginated<LicenseRecord>>('/admin/licenses', {
        query: {
          page: targetPage,
          status: status === 'all' ? undefined : status,
        },
      });
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load licenses.');
    } finally {
      setLoading(false);
    }
  }, [api, page, statusFilter]);

  useEffect(() => {
    void load(page, statusFilter);
  }, [load, page, statusFilter]);

  async function openCreateModal() {
    setFormError(null);
    setShowCreate(true);
    try {
      const [projRes, cliRes] = await Promise.all([
        api.request<Paginated<ProjectRecord>>('/admin/projects', { query: { status: 'active' } }),
        api.request<Paginated<ClientRecord>>('/admin/clients'),
      ]);
      setProjects(projRes.data);
      setClients(cliRes.data);
      if (projRes.data[0] && !projectId) setProjectId(projRes.data[0].id);
      if (cliRes.data[0] && !clientId) setClientId(cliRes.data[0].id);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to load projects or clients.');
    }
  }

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setFormError(null);
    setSaving(true);
    try {
      const res = await api.request<IssuedLicenseResponse>('/admin/licenses', {
        method: 'POST',
        body: {
          project_id: projectId,
          client_id: clientId,
          label: label.trim(),
          max_installations: Number(maxInstallations),
          min_sequence_number: Number(minSequence),
          lease_ttl_seconds: Math.round(Number(leaseDays) * 86400),
          expires_at: expiresAt ? new Date(`${expiresAt}T23:59:59Z`).toISOString() : null,
        },
      });
      setShowCreate(false);
      setLabel('');
      setExpiresAt('');
      setIssuedSecret({ key: res.license_key, notice: res.notice });
      await load(1, statusFilter);
      setPage(1);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to issue license.');
    } finally {
      setSaving(false);
    }
  }

  async function handleAction(license: LicenseRecord, action: 'suspend' | 'activate' | 'revoke') {
    try {
      await api.request(`/admin/licenses/${license.id}/${action}`, {
        method: 'POST',
        body: action === 'revoke' ? { reason: 'Revoked from control plane dashboard' } : undefined,
      });
      await load(page, statusFilter);
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to ${action} license.`);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Licenses"
        description="Issue, suspend, or permanently revoke application licenses. Plaintext keys appear once on creation."
        action={
          isOperator && (
            <button
              type="button"
              onClick={() => void openCreateModal()}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800 whitespace-nowrap cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              Issue license
            </button>
          )
        }
      />

      <div className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-md">
        {STATUS_FILTERS.map((s) => (
          <button
            key={s}
            type="button"
            onClick={() => {
              setPage(1);
              setStatusFilter(s);
            }}
            className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap transition-colors cursor-pointer ${
              statusFilter === s
                ? 'bg-white text-slate-900 shadow-sm'
                : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            {s.charAt(0).toUpperCase() + s.slice(1)}
          </button>
        ))}
      </div>

      {error && <ErrorNotice message={error} onRetry={() => void load(page, statusFilter)} />}

      {loading ? (
        <SkeletonRows rows={5} columns={7} />
      ) : !data || data.data.length === 0 ? (
        <EmptyState
          title="No licenses found"
          description="Issue a license tying a client organization to a protected Laravel project."
          action={
            isOperator && (
              <button
                type="button"
                onClick={() => void openCreateModal()}
                className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800 cursor-pointer"
              >
                Issue first license
              </button>
            )
          }
        />
      ) : (
        <div>
          <div className="overflow-x-auto border border-slate-200 bg-white rounded-md">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                  <th className="px-4 py-2.5">Label &amp; Key prefix</th>
                  <th className="px-4 py-2.5">Project</th>
                  <th className="px-4 py-2.5">Client</th>
                  <th className="px-4 py-2.5 text-right">Installs</th>
                  <th className="px-4 py-2.5">Lease</th>
                  <th className="px-4 py-2.5">Expires</th>
                  <th className="px-4 py-2.5">Status</th>
                  {isOperator && <th className="px-4 py-2.5 text-right">Actions</th>}
                </tr>
              </thead>
              <tbody>
                {data.data.map((lic) => (
                  <tr key={lic.id} className="border-b border-slate-100 last:border-b-0 h-11 hover:bg-slate-50">
                    <td className="px-4 py-2">
                      <div className="font-medium text-slate-900">{lic.label}</div>
                      <div className="font-mono text-xs text-slate-500">{lic.key_prefix}…</div>
                    </td>
                    <td className="px-4 py-2 text-xs text-slate-700">{lic.project?.name || '—'}</td>
                    <td className="px-4 py-2 text-xs text-slate-700">{lic.client?.name || '—'}</td>
                    <td className="px-4 py-2 text-right font-mono text-xs tabular-nums text-slate-800">
                      {lic.installations_count ?? 0}/{lic.max_installations}
                    </td>
                    <td className="px-4 py-2 font-mono text-xs tabular-nums text-slate-600">
                      {formatDurationDays(lic.lease_ttl_seconds)}
                    </td>
                    <td className="px-4 py-2 font-mono text-xs text-slate-500 whitespace-nowrap tabular-nums">
                      {lic.expires_at ? formatDateTime(lic.expires_at).slice(0, 10) : 'No expiry'}
                    </td>
                    <td className="px-4 py-2">
                      <StatusText status={lic.status} />
                    </td>
                    {isOperator && (
                      <td className="px-4 py-2 text-right space-x-3 whitespace-nowrap">
                        {lic.status === 'active' && (
                          <button
                            type="button"
                            onClick={() => void handleAction(lic, 'suspend')}
                            className="text-xs font-medium text-amber-700 hover:underline cursor-pointer"
                          >
                            Suspend
                          </button>
                        )}
                        {lic.status === 'suspended' && (
                          <button
                            type="button"
                            onClick={() => void handleAction(lic, 'activate')}
                            className="text-xs font-medium text-emerald-700 hover:underline cursor-pointer"
                          >
                            Activate
                          </button>
                        )}
                        {lic.status !== 'revoked' && (
                          <button
                            type="button"
                            onClick={() => void handleAction(lic, 'revoke')}
                            className="text-xs font-medium text-red-700 hover:underline cursor-pointer"
                          >
                            Revoke
                          </button>
                        )}
                      </td>
                    )}
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pagination
            currentPage={data.current_page}
            lastPage={data.last_page}
            total={data.total}
            onPageChange={setPage}
          />
        </div>
      )}

      {showCreate && (
        <Modal title="Issue license" onClose={() => setShowCreate(false)}>
          <form onSubmit={handleCreate} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Project</label>
              <select
                required
                value={projectId}
                onChange={(e) => setProjectId(e.target.value)}
                className="w-full rounded border border-slate-300 bg-white px-3 py-2 text-sm"
              >
                {projects.length === 0 && <option value="">No active projects</option>}
                {projects.map((p) => (
                  <option key={p.id} value={p.id}>
                    {p.name} ({p.slug})
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Client</label>
              <select
                required
                value={clientId}
                onChange={(e) => setClientId(e.target.value)}
                className="w-full rounded border border-slate-300 bg-white px-3 py-2 text-sm"
              >
                {clients.length === 0 && <option value="">No clients available</option>}
                {clients.map((c) => (
                  <option key={c.id} value={c.id}>
                    {c.name} {c.company ? `— ${c.company}` : ''}
                  </option>
                ))}
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Label</label>
              <input
                type="text"
                required
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="Production VPS"
                className="w-full rounded border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div className="grid grid-cols-3 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Max installs</label>
                <input
                  type="number"
                  min={1}
                  max={100}
                  required
                  value={maxInstallations}
                  onChange={(e) => setMaxInstallations(Number(e.target.value))}
                  className="w-full font-mono rounded border border-slate-300 px-3 py-2 text-xs tabular-nums"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Min seq</label>
                <input
                  type="number"
                  min={1}
                  required
                  value={minSequence}
                  onChange={(e) => setMinSequence(Number(e.target.value))}
                  className="w-full font-mono rounded border border-slate-300 px-3 py-2 text-xs tabular-nums"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Lease (days)</label>
                <input
                  type="number"
                  min={1}
                  max={30}
                  required
                  value={leaseDays}
                  onChange={(e) => setLeaseDays(Number(e.target.value))}
                  className="w-full font-mono rounded border border-slate-300 px-3 py-2 text-xs tabular-nums"
                />
              </div>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Hard expiry date (optional)</label>
              <input
                type="date"
                value={expiresAt}
                onChange={(e) => setExpiresAt(e.target.value)}
                className="w-full rounded border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            {formError && <p className="text-xs text-red-700">{formError}</p>}
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowCreate(false)}
                className="px-4 py-2 text-xs font-medium border border-slate-300 rounded hover:bg-slate-50 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={saving || !projectId || !clientId}
                className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
              >
                {saving ? 'Issuing…' : 'Issue license'}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {issuedSecret && (
        <SecretOnceModal
          title="License key issued"
          secretLabel="Plaintext license key (shown once)"
          secretValue={issuedSecret.key}
          notice={issuedSecret.notice}
          onClose={() => setIssuedSecret(null)}
        />
      )}
    </div>
  );
}
