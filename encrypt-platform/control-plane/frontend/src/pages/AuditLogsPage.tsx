import { useCallback, useEffect, useState } from 'react';
import { RefreshCw } from 'lucide-react';
import { ControlPlaneApiClient } from '../lib/api';
import { formatDateTime, shortId } from '../lib/format';
import type { AuditLogRecord, Paginated } from '../types/api';
import { EmptyState, ErrorNotice, PageHeader, Pagination, SkeletonRows } from '../components/ui';

export function AuditLogsPage({ api }: { api: ControlPlaneApiClient }) {
  const [data, setData] = useState<Paginated<AuditLogRecord> | null>(null);
  const [actorType, setActorType] = useState('all');
  const [actionFilter, setActionFilter] = useState('');
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const load = useCallback(async (targetPage = page, actor = actorType, action = actionFilter) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.request<Paginated<AuditLogRecord>>('/admin/audit-logs', {
        query: {
          page: targetPage,
          actor_type: actor === 'all' ? undefined : actor,
          action: action.trim() || undefined,
        },
      });
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load audit logs.');
    } finally {
      setLoading(false);
    }
  }, [api, page, actorType, actionFilter]);

  useEffect(() => {
    void load(page, actorType, actionFilter);
  }, [load, page, actorType, actionFilter]);

  return (
    <div className="space-y-6">
      <PageHeader
        title="Audit Logs"
        description="Immutable, append-only record of licensing, release, and administrative events."
        action={
          <button
            type="button"
            onClick={() => void load(page, actorType, actionFilter)}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 border border-slate-300 bg-white rounded hover:bg-slate-50 cursor-pointer"
          >
            <RefreshCw className="w-3.5 h-3.5" />
            Refresh
          </button>
        }
      />

      <div className="flex flex-wrap items-center gap-3">
        <div className="inline-flex items-center gap-1 p-1 bg-slate-100 rounded-md">
          {['all', 'user', 'cli', 'runtime', 'system'].map((type) => (
            <button
              key={type}
              type="button"
              onClick={() => {
                setPage(1);
                setActorType(type);
              }}
              className={`px-3 py-1.5 text-xs font-medium rounded whitespace-nowrap cursor-pointer ${
                actorType === type ? 'bg-white text-slate-900 shadow-sm' : 'text-slate-600 hover:text-slate-900'
              }`}
            >
              {type.charAt(0).toUpperCase() + type.slice(1)}
            </button>
          ))}
        </div>
        <input
          type="text"
          value={actionFilter}
          onChange={(e) => {
            setPage(1);
            setActionFilter(e.target.value);
          }}
          placeholder="Exact action (e.g. license.issued)"
          className="font-mono rounded border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 w-64"
        />
      </div>

      {error && <ErrorNotice message={error} onRetry={() => void load(page, actorType, actionFilter)} />}

      {loading ? (
        <SkeletonRows rows={8} columns={5} />
      ) : !data || data.data.length === 0 ? (
        <EmptyState
          title="No matching audit events"
          description="Try clearing the filters or wait for new activity on the licensing server."
        />
      ) : (
        <div>
          <div className="overflow-x-auto border border-slate-200 bg-white rounded-md">
            <table className="w-full text-left border-collapse text-sm">
              <thead>
                <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                  <th className="px-4 py-2.5">Timestamp</th>
                  <th className="px-4 py-2.5">Action</th>
                  <th className="px-4 py-2.5">Actor</th>
                  <th className="px-4 py-2.5">Resource</th>
                  <th className="px-4 py-2.5">IP</th>
                  <th className="px-4 py-2.5">Details</th>
                </tr>
              </thead>
              <tbody>
                {data.data.map((row) => (
                  <tr key={row.id} className="border-b border-slate-100 last:border-b-0 h-10 hover:bg-slate-50">
                    <td className="px-4 py-2 font-mono text-xs text-slate-600 whitespace-nowrap tabular-nums">
                      {formatDateTime(row.created_at)}
                    </td>
                    <td className="px-4 py-2 font-mono text-xs text-slate-900 whitespace-nowrap">
                      {row.action}
                    </td>
                    <td className="px-4 py-2 text-xs text-slate-600">{row.actor_type}</td>
                    <td className="px-4 py-2 font-mono text-xs text-slate-600 whitespace-nowrap">
                      {row.resource_type} · {shortId(row.resource_id)}
                    </td>
                    <td className="px-4 py-2 font-mono text-xs text-slate-500">{row.ip_address || '—'}</td>
                    <td className="px-4 py-2 font-mono text-[11px] text-slate-500 max-w-xs truncate">
                      {row.metadata_json || '{}'}
                    </td>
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
    </div>
  );
}
