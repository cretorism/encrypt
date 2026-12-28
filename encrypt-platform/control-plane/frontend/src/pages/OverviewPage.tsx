import { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { ControlPlaneApiClient } from '../lib/api';
import { formatDateTime, shortId } from '../lib/format';
import type { DashboardSummary } from '../types/api';
import { EmptyState, ErrorNotice, PageHeader, SkeletonRows } from '../components/ui';

interface OverviewPageProps {
  api: ControlPlaneApiClient;
  onNavigate: (tab: string) => void;
}

export function OverviewPage({ api, onNavigate }: OverviewPageProps) {
  const [summary, setSummary] = useState<DashboardSummary | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      const data = await api.request<DashboardSummary>('/admin/dashboard/summary');
      setSummary(data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load dashboard summary.');
    } finally {
      setLoading(false);
    }
  }, [api]);

  useEffect(() => {
    void load();
  }, [load]);

  const metrics = summary
    ? [
        { label: 'Active projects', value: summary.counts.projects, target: 'projects' },
        { label: 'Active clients', value: summary.counts.clients, target: 'clients' },
        { label: 'Active licenses', value: summary.counts.licenses_active, target: 'licenses' },
        { label: 'Running deployments', value: summary.counts.deployments_running, target: 'deployments' },
        { label: 'Published releases', value: summary.counts.releases, target: 'projects' },
        { label: 'Active installations', value: summary.counts.installations_active, target: 'deployments' },
        { label: 'Leases expiring in 3d', value: summary.counts.leases_expiring_soon, target: 'deployments' },
        { label: 'Revoked licenses', value: summary.counts.licenses_revoked, target: 'licenses' },
      ]
    : [];

  return (
    <div className="space-y-8">
      <PageHeader
        title="Overview"
        description={
          summary
            ? `Snapshot from ${formatDateTime(summary.server_time)}`
            : 'Live licensing, release, and deployment counts from the control plane.'
        }
        action={
          <button
            type="button"
            onClick={() => void load()}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 border border-slate-300 bg-white rounded hover:bg-slate-50 whitespace-nowrap cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        }
      />

      {error && <ErrorNotice message={error} onRetry={() => void load()} />}

      {loading ? (
        <SkeletonRows rows={6} columns={4} />
      ) : summary ? (
        <>
          <section className="grid grid-cols-2 lg:grid-cols-4 border border-slate-200 bg-white rounded-md divide-y lg:divide-y-0 lg:divide-x divide-slate-200">
            {metrics.slice(0, 4).map((m) => (
              <button
                key={m.label}
                type="button"
                onClick={() => onNavigate(m.target)}
                className="p-5 text-left hover:bg-slate-50 transition-colors cursor-pointer"
              >
                <div className="text-xs font-medium text-slate-500">{m.label}</div>
                <div className="mt-2 text-3xl font-semibold text-slate-900 font-mono tabular-nums">
                  {m.value}
                </div>
              </button>
            ))}
          </section>

          <section className="grid grid-cols-2 lg:grid-cols-4 gap-x-8 gap-y-4 border-b border-slate-200 pb-6">
            {metrics.slice(4).map((m) => (
              <div key={m.label} className="flex items-baseline justify-between gap-2">
                <span className="text-sm text-slate-600">{m.label}</span>
                <span className="text-sm font-semibold font-mono tabular-nums text-slate-900">
                  {m.value}
                </span>
              </div>
            ))}
          </section>

          <section>
            <div className="flex items-center justify-between mb-3">
              <h2 className="text-base font-semibold text-slate-900">Recent audit events</h2>
              <button
                type="button"
                onClick={() => onNavigate('audit')}
                className="text-xs font-medium text-slate-700 hover:text-slate-900 underline cursor-pointer"
              >
                View all logs
              </button>
            </div>

            {summary.recent_audits.length === 0 ? (
              <EmptyState
                title="No audit events yet"
                description="Actions such as issuing licenses, publishing releases, and revoking installations will appear here automatically."
              />
            ) : (
              <div className="overflow-x-auto border border-slate-200 bg-white rounded-md">
                <table className="w-full text-left border-collapse text-sm">
                  <thead>
                    <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                      <th className="px-4 py-2.5">Timestamp</th>
                      <th className="px-4 py-2.5">Action</th>
                      <th className="px-4 py-2.5">Actor</th>
                      <th className="px-4 py-2.5">Resource</th>
                      <th className="px-4 py-2.5">IP</th>
                    </tr>
                  </thead>
                  <tbody>
                    {summary.recent_audits.map((row) => (
                      <tr key={row.id} className="border-b border-slate-100 last:border-b-0 h-10 hover:bg-slate-50">
                        <td className="px-4 py-2 font-mono text-xs text-slate-600 whitespace-nowrap tabular-nums">
                          {formatDateTime(row.created_at)}
                        </td>
                        <td className="px-4 py-2 font-mono text-xs text-slate-900">{row.action}</td>
                        <td className="px-4 py-2 text-xs text-slate-600">{row.actor_type}</td>
                        <td className="px-4 py-2 text-xs text-slate-600 font-mono">
                          {row.resource_type} · {shortId(row.resource_id)}
                        </td>
                        <td className="px-4 py-2 text-xs text-slate-500 font-mono">{row.ip_address || '—'}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              </div>
            )}
          </section>
        </>
      ) : null}
    </div>
  );
}
