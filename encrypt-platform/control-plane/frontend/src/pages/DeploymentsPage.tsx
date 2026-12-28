import { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { ControlPlaneApiClient } from '../lib/api';
import { canOperate, formatDateTime, formatUptime } from '../lib/format';
import type {
  DeploymentRecord,
  InstallationRecord,
  LeaseRecord,
  Paginated,
  UserRole,
} from '../types/api';
import { EmptyState, ErrorNotice, PageHeader, Pagination, SkeletonRows, StatusText } from '../components/ui';

interface DeploymentsPageProps {
  api: ControlPlaneApiClient;
  role: UserRole;
}

type TabKey = 'deployments' | 'installations' | 'leases';

export function DeploymentsPage({ api, role }: DeploymentsPageProps) {
  const [tab, setTab] = useState<TabKey>('deployments');
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [deployments, setDeployments] = useState<Paginated<DeploymentRecord> | null>(null);
  const [installations, setInstallations] = useState<Paginated<InstallationRecord> | null>(null);
  const [leases, setLeases] = useState<Paginated<LeaseRecord> | null>(null);

  const isOperator = canOperate(role);

  const load = useCallback(async (activeTab = tab, targetPage = page) => {
    setLoading(true);
    setError(null);
    try {
      if (activeTab === 'deployments') {
        setDeployments(await api.request<Paginated<DeploymentRecord>>('/admin/deployments', { query: { page: targetPage } }));
      } else if (activeTab === 'installations') {
        setInstallations(await api.request<Paginated<InstallationRecord>>('/admin/installations', { query: { page: targetPage } }));
      } else {
        setLeases(await api.request<Paginated<LeaseRecord>>('/admin/leases', { query: { page: targetPage } }));
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : `Failed to load ${activeTab}.`);
    } finally {
      setLoading(false);
    }
  }, [api, tab, page]);

  useEffect(() => {
    void load(tab, page);
  }, [load, tab, page]);

  async function handleRevokeInstallation(inst: InstallationRecord) {
    try {
      await api.request(`/admin/installations/${inst.id}/revoke`, {
        method: 'POST',
        body: { reason: 'Revoked from control plane dashboard' },
      });
      await load(tab, page);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke installation.');
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Deployments & Leases"
        description="Runtime heartbeats, enrolled client VPS installations, and 14-day renewable lease history."
        action={
          <button
            type="button"
            onClick={() => void load(tab, page)}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 border border-slate-300 bg-white rounded hover:bg-slate-50 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        }
      />

      <div className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-md">
        {(['deployments', 'installations', 'leases'] as TabKey[]).map((key) => (
          <button
            key={key}
            type="button"
            onClick={() => {
              setPage(1);
              setTab(key);
            }}
            className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap cursor-pointer ${
              tab === key ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
            }`}
          >
            {key.charAt(0).toUpperCase() + key.slice(1)}
          </button>
        ))}
      </div>

      {error && <ErrorNotice message={error} onRetry={() => void load(tab, page)} />}

      {loading ? (
        <SkeletonRows rows={5} columns={6} />
      ) : tab === 'deployments' ? (
        !deployments || deployments.data.length === 0 ? (
          <EmptyState
            title="No deployments reporting yet"
            description="Once a client VPS runs encrypt_platform open and sends its first signed heartbeat, it will appear here."
          />
        ) : (
          <div>
            <div className="overflow-x-auto border border-slate-200 bg-white rounded-md">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                    <th className="px-4 py-2.5">Host</th>
                    <th className="px-4 py-2.5">Project &amp; Release</th>
                    <th className="px-4 py-2.5">Listen addr</th>
                    <th className="px-4 py-2.5 text-right">Uptime</th>
                    <th className="px-4 py-2.5">Last heartbeat</th>
                    <th className="px-4 py-2.5">State</th>
                  </tr>
                </thead>
                <tbody>
                  {deployments.data.map((dep) => (
                    <tr key={dep.id} className="border-b border-slate-100 last:border-b-0 h-11 hover:bg-slate-50">
                      <td className="px-4 py-2 font-mono text-xs text-slate-900">
                        {dep.installation?.hostname || '—'}
                      </td>
                      <td className="px-4 py-2 text-xs text-slate-700">
                        {dep.installation?.license?.project?.name || '—'} ·{' '}
                        <span className="font-mono">v{dep.release?.version || '—'}</span>
                      </td>
                      <td className="px-4 py-2 font-mono text-xs text-slate-600">{dep.listen_addr}</td>
                      <td className="px-4 py-2 text-right font-mono text-xs tabular-nums text-slate-700">
                        {formatUptime(dep.uptime_seconds)}
                      </td>
                      <td className="px-4 py-2 font-mono text-xs text-slate-500 whitespace-nowrap tabular-nums">
                        {formatDateTime(dep.last_heartbeat_at)}
                      </td>
                      <td className="px-4 py-2">
                        <StatusText status={dep.state} />
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
            <Pagination
              currentPage={deployments.current_page}
              lastPage={deployments.last_page}
              total={deployments.total}
              onPageChange={setPage}
            />
          </div>
        )
      ) : tab === 'installations' ? (
        !installations || installations.data.length === 0 ? (
          <EmptyState
            title="No installations enrolled"
            description="Client servers appear here once activated via encrypt_platform activate."
          />
        ) : (
          <div>
            <div className="overflow-x-auto border border-slate-200 bg-white rounded-md">
              <table className="w-full text-left border-collapse text-sm">
                <thead>
                  <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                    <th className="px-4 py-2.5">Hostname</th>
                    <th className="px-4 py-2.5">Platform</th>
                    <th className="px-4 py-2.5">License</th>
                    <th className="px-4 py-2.5">Last seen</th>
                    <th className="px-4 py-2.5">Status</th>
                    {isOperator && <th className="px-4 py-2.5 text-right">Action</th>}
                  </tr>
                </thead>
                <tbody>
                  {installations.data.map((inst) => (
                    <tr key={inst.id} className="border-b border-slate-100 last:border-b-0 h-11 hover:bg-slate-50">
                      <td className="px-4 py-2 font-mono text-xs text-slate-900">{inst.hostname}</td>
                      <td className="px-4 py-2 text-xs text-slate-600">
                        {inst.os_info} · {inst.arch} · <span className="font-mono">v{inst.runtime_version}</span>
                      </td>
                      <td className="px-4 py-2 text-xs text-slate-700">{inst.license?.label || '—'}</td>
                      <td className="px-4 py-2 font-mono text-xs text-slate-500 whitespace-nowrap tabular-nums">
                        {formatDateTime(inst.last_seen_at)}
                      </td>
                      <td className="px-4 py-2">
                        <StatusText status={inst.status} />
                      </td>
                      {isOperator && (
                        <td className="px-4 py-2 text-right">
                          {inst.status === 'active' && (
                            <button
                              type="button"
                              onClick={() => void handleRevokeInstallation(inst)}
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
              currentPage={installations.current_page}
              lastPage={installations.last_page}
              total={installations.total}
              onPageChange={setPage}
            />
          </div>
        )
      ) : !leases || leases.data.length === 0 ? (
        <EmptyState
          title="No leases issued yet"
          description="Signed 14-day leases are issued when a client runtime activates or renews."
        />
      ) : (
        <div>
          <div className="overflow-x-auto border border-slate-200 bg-white rounded-md">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                  <th className="px-4 py-2.5">Host</th>
                  <th className="px-4 py-2.5">Release</th>
                  <th className="px-4 py-2.5">Issued</th>
                  <th className="px-4 py-2.5">Renew after</th>
                  <th className="px-4 py-2.5">Expires</th>
                  <th className="px-4 py-2.5">Status</th>
                </tr>
              </thead>
              <tbody>
                {leases.data.map((lease) => (
                  <tr key={lease.id} className="border-b border-slate-100 last:border-b-0 h-11 hover:bg-slate-50">
                    <td className="px-4 py-2 font-mono text-xs text-slate-900">
                      {lease.installation?.hostname || '—'}
                    </td>
                    <td className="px-4 py-2 font-mono text-xs text-slate-700">
                      v{lease.release?.version || '—'} (seq {lease.release?.sequence_number ?? '—'})
                    </td>
                    <td className="px-4 py-2 font-mono text-xs text-slate-500 whitespace-nowrap tabular-nums">
                      {formatDateTime(lease.issued_at)}
                    </td>
                    <td className="px-4 py-2 font-mono text-xs text-slate-500 whitespace-nowrap tabular-nums">
                      {formatDateTime(lease.renew_after)}
                    </td>
                    <td className="px-4 py-2 font-mono text-xs text-slate-700 whitespace-nowrap tabular-nums">
                      {formatDateTime(lease.expires_at)}
                    </td>
                    <td className="px-4 py-2">
                      <StatusText status={lease.status} />
                    </td>
                  </tr>
                ))}
              </tbody>
            </table>
          </div>
          <Pagination
            currentPage={leases.current_page}
            lastPage={leases.last_page}
            total={leases.total}
            onPageChange={setPage}
          />
        </div>
      )}
    </div>
  );
}
