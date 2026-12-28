import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { Plus, Search } from 'lucide-react';
import { ControlPlaneApiClient } from '../lib/api';
import { canOperate, formatDateTime } from '../lib/format';
import type { ClientRecord, Paginated, UserRole } from '../types/api';
import { EmptyState, ErrorNotice, Modal, PageHeader, Pagination, SkeletonRows, StatusText } from '../components/ui';

interface ClientsPageProps {
  api: ControlPlaneApiClient;
  role: UserRole;
}

export function ClientsPage({ api, role }: ClientsPageProps) {
  const [data, setData] = useState<Paginated<ClientRecord> | null>(null);
  const [search, setSearch] = useState('');
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showCreate, setShowCreate] = useState(false);

  const [name, setName] = useState('');
  const [company, setCompany] = useState('');
  const [contactEmail, setContactEmail] = useState('');
  const [notes, setNotes] = useState('');
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const isOperator = canOperate(role);

  const load = useCallback(async (targetPage = page, term = search) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.request<Paginated<ClientRecord>>('/admin/clients', {
        query: { page: targetPage, search: term.trim() || undefined },
      });
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load clients.');
    } finally {
      setLoading(false);
    }
  }, [api, page, search]);

  useEffect(() => {
    const handle = setTimeout(() => {
      void load(page, search);
    }, 200);
    return () => clearTimeout(handle);
  }, [load, page, search]);

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setFormError(null);
    setSaving(true);
    try {
      await api.request('/admin/clients', {
        method: 'POST',
        body: {
          name: name.trim(),
          company: company.trim() || null,
          contact_email: contactEmail.trim(),
          notes: notes.trim() || null,
        },
      });
      setShowCreate(false);
      setName('');
      setCompany('');
      setContactEmail('');
      setNotes('');
      setPage(1);
      await load(1, search);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to create client.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Clients"
        description="Customer organizations licensed to run protected applications."
        action={
          isOperator && (
            <button
              type="button"
              onClick={() => setShowCreate(true)}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800 whitespace-nowrap cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              New client
            </button>
          )
        }
      />

      <div className="relative max-w-sm">
        <Search className="w-4 h-4 text-slate-400 absolute left-3 top-1/2 -translate-y-1/2" />
        <input
          type="search"
          value={search}
          onChange={(e) => {
            setPage(1);
            setSearch(e.target.value);
          }}
          placeholder="Search name, company, or email"
          className="w-full rounded border border-slate-300 bg-white pl-9 pr-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none"
        />
      </div>

      {error && <ErrorNotice message={error} onRetry={() => void load(page, search)} />}

      {loading ? (
        <SkeletonRows rows={5} columns={5} />
      ) : !data || data.data.length === 0 ? (
        <EmptyState
          title="No clients found"
          description="Add a client organization before issuing application licenses."
          action={
            isOperator && (
              <button
                type="button"
                onClick={() => setShowCreate(true)}
                className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800 cursor-pointer"
              >
                Add first client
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
                  <th className="px-4 py-2.5">Name</th>
                  <th className="px-4 py-2.5">Company</th>
                  <th className="px-4 py-2.5">Contact email</th>
                  <th className="px-4 py-2.5 text-right">Licenses</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5">Created</th>
                </tr>
              </thead>
              <tbody>
                {data.data.map((client) => (
                  <tr key={client.id} className="border-b border-slate-100 last:border-b-0 h-11 hover:bg-slate-50">
                    <td className="px-4 py-2 font-medium text-slate-900">{client.name}</td>
                    <td className="px-4 py-2 text-slate-600">{client.company || '—'}</td>
                    <td className="px-4 py-2 font-mono text-xs text-slate-600">{client.contact_email}</td>
                    <td className="px-4 py-2 text-right font-mono text-xs tabular-nums text-slate-900">
                      {client.licenses_count ?? 0}
                    </td>
                    <td className="px-4 py-2">
                      <StatusText status={client.status} />
                    </td>
                    <td className="px-4 py-2 font-mono text-xs text-slate-500 whitespace-nowrap tabular-nums">
                      {formatDateTime(client.created_at)}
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

      {showCreate && (
        <Modal title="New client" onClose={() => setShowCreate(false)}>
          <form onSubmit={handleCreate} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Contact name</label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                className="w-full rounded border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Company (optional)</label>
              <input
                type="text"
                value={company}
                onChange={(e) => setCompany(e.target.value)}
                className="w-full rounded border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Contact email</label>
              <input
                type="email"
                required
                value={contactEmail}
                onChange={(e) => setContactEmail(e.target.value)}
                className="w-full rounded border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Notes (optional)</label>
              <textarea
                rows={2}
                value={notes}
                onChange={(e) => setNotes(e.target.value)}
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
                disabled={saving}
                className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
              >
                {saving ? 'Saving…' : 'Create client'}
              </button>
            </div>
          </form>
        </Modal>
      )}
    </div>
  );
}
