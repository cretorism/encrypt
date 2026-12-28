import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { Plus } from 'lucide-react';
import { ControlPlaneApiClient } from '../lib/api';
import { canAdminister, formatBytes, formatDateTime } from '../lib/format';
import type { Paginated, ProjectRecord, ReleaseRecord, UserRole } from '../types/api';
import { EmptyState, ErrorNotice, Modal, PageHeader, Pagination, SkeletonRows, StatusText } from '../components/ui';

interface ProjectsPageProps {
  api: ControlPlaneApiClient;
  role: UserRole;
}

export function ProjectsPage({ api, role }: ProjectsPageProps) {
  const [data, setData] = useState<Paginated<ProjectRecord> | null>(null);
  const [page, setPage] = useState(1);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);
  const [showCreate, setShowCreate] = useState(false);

  const [selectedProject, setSelectedProject] = useState<ProjectRecord | null>(null);
  const [releases, setReleases] = useState<ReleaseRecord[] | null>(null);
  const [releasesLoading, setReleasesLoading] = useState(false);

  const [slug, setSlug] = useState('');
  const [name, setName] = useState('');
  const [phpVersion, setPhpVersion] = useState('8.3');
  const [tmpfsMb, setTmpfsMb] = useState(512);
  const [description, setDescription] = useState('');
  const [formError, setFormError] = useState<string | null>(null);
  const [saving, setSaving] = useState(false);

  const isAdmin = canAdminister(role);

  const load = useCallback(async (targetPage = page) => {
    setLoading(true);
    setError(null);
    try {
      const res = await api.request<Paginated<ProjectRecord>>('/admin/projects', {
        query: { page: targetPage },
      });
      setData(res);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load projects.');
    } finally {
      setLoading(false);
    }
  }, [api, page]);

  useEffect(() => {
    void load(page);
  }, [load, page]);

  async function openReleases(project: ProjectRecord) {
    setSelectedProject(project);
    setReleases(null);
    setReleasesLoading(true);
    try {
      const res = await api.request<Paginated<ReleaseRecord>>(`/admin/projects/${project.id}/releases`);
      setReleases(res.data);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load releases.');
      setSelectedProject(null);
    } finally {
      setReleasesLoading(false);
    }
  }

  async function handleRevokeRelease(release: ReleaseRecord) {
    try {
      await api.request(`/admin/releases/${release.id}/revoke`, {
        method: 'POST',
        body: { reason: 'Revoked from control plane dashboard' },
      });
      if (selectedProject) {
        await openReleases(selectedProject);
      }
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke release.');
    }
  }

  async function handleArchive(project: ProjectRecord) {
    try {
      await api.request(`/admin/projects/${project.id}`, { method: 'DELETE' });
      await load(page);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to archive project.');
    }
  }

  async function handleCreate(e: FormEvent) {
    e.preventDefault();
    setFormError(null);
    setSaving(true);
    try {
      await api.request('/admin/projects', {
        method: 'POST',
        body: {
          slug: slug.trim().toLowerCase(),
          name: name.trim(),
          framework: 'laravel',
          default_php_version: phpVersion.trim(),
          default_tmpfs_mb: Number(tmpfsMb),
          description: description.trim() || null,
        },
      });
      setShowCreate(false);
      setSlug('');
      setName('');
      setDescription('');
      setPage(1);
      await load(1);
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to create project.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Projects & Releases"
        description="Registered Laravel applications and their signed .secure release manifests."
        action={
          isAdmin && (
            <button
              type="button"
              onClick={() => setShowCreate(true)}
              className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800 whitespace-nowrap cursor-pointer"
            >
              <Plus className="w-3.5 h-3.5" />
              New project
            </button>
          )
        }
      />

      {error && <ErrorNotice message={error} onRetry={() => void load(page)} />}

      {loading ? (
        <SkeletonRows rows={5} columns={6} />
      ) : !data || data.data.length === 0 ? (
        <EmptyState
          title="No projects registered"
          description="Register a Laravel application project before publishing encrypted releases via the encrypt CLI."
          action={
            isAdmin && (
              <button
                type="button"
                onClick={() => setShowCreate(true)}
                className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800 cursor-pointer"
              >
                Create first project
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
                  <th className="px-4 py-2.5">Slug</th>
                  <th className="px-4 py-2.5">Runtime</th>
                  <th className="px-4 py-2.5 text-right">Releases</th>
                  <th className="px-4 py-2.5 text-right">Licenses</th>
                  <th className="px-4 py-2.5">Status</th>
                  <th className="px-4 py-2.5 text-right">Actions</th>
                </tr>
              </thead>
              <tbody>
                {data.data.map((proj) => (
                  <tr key={proj.id} className="border-b border-slate-100 last:border-b-0 h-11 hover:bg-slate-50">
                    <td className="px-4 py-2 font-medium text-slate-900">{proj.name}</td>
                    <td className="px-4 py-2 font-mono text-xs text-slate-600">{proj.slug}</td>
                    <td className="px-4 py-2 text-xs text-slate-600 font-mono tabular-nums">
                      PHP {proj.default_php_version} · {proj.default_tmpfs_mb} MB tmpfs
                    </td>
                    <td className="px-4 py-2 text-right font-mono text-xs tabular-nums text-slate-900">
                      {proj.releases_count ?? 0}
                    </td>
                    <td className="px-4 py-2 text-right font-mono text-xs tabular-nums text-slate-900">
                      {proj.licenses_count ?? 0}
                    </td>
                    <td className="px-4 py-2">
                      <StatusText status={proj.status} />
                    </td>
                    <td className="px-4 py-2 text-right space-x-3 whitespace-nowrap">
                      <button
                        type="button"
                        onClick={() => void openReleases(proj)}
                        className="text-xs font-medium text-slate-700 hover:text-slate-900 underline cursor-pointer"
                      >
                        Releases
                      </button>
                      {isAdmin && proj.status === 'active' && (
                        <button
                          type="button"
                          onClick={() => void handleArchive(proj)}
                          className="text-xs font-medium text-slate-500 hover:text-red-700 cursor-pointer"
                        >
                          Archive
                        </button>
                      )}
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
        <Modal title="New project" onClose={() => setShowCreate(false)}>
          <form onSubmit={handleCreate} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Display name</label>
              <input
                type="text"
                required
                value={name}
                onChange={(e) => setName(e.target.value)}
                placeholder="Acme ERP"
                className="w-full rounded border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Project slug</label>
              <input
                type="text"
                required
                pattern="^[a-z0-9][a-z0-9-]{1,62}$"
                value={slug}
                onChange={(e) => setSlug(e.target.value)}
                placeholder="acme-erp"
                className="w-full font-mono rounded border border-slate-300 px-3 py-2 text-xs"
              />
            </div>
            <div className="grid grid-cols-2 gap-3">
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">PHP version</label>
                <input
                  type="text"
                  required
                  value={phpVersion}
                  onChange={(e) => setPhpVersion(e.target.value)}
                  className="w-full font-mono rounded border border-slate-300 px-3 py-2 text-xs"
                />
              </div>
              <div>
                <label className="block text-xs font-medium text-slate-700 mb-1">Default tmpfs (MB)</label>
                <input
                  type="number"
                  min={64}
                  max={4096}
                  required
                  value={tmpfsMb}
                  onChange={(e) => setTmpfsMb(Number(e.target.value))}
                  className="w-full font-mono rounded border border-slate-300 px-3 py-2 text-xs tabular-nums"
                />
              </div>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Notes (optional)</label>
              <textarea
                rows={2}
                value={description}
                onChange={(e) => setDescription(e.target.value)}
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
                {saving ? 'Creating…' : 'Create project'}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {selectedProject && (
        <Modal
          title={`Releases — ${selectedProject.name}`}
          onClose={() => setSelectedProject(null)}
        >
          {releasesLoading ? (
            <SkeletonRows rows={3} columns={4} />
          ) : !releases || releases.length === 0 ? (
            <p className="text-sm text-slate-600">
              No releases published yet. Run{' '}
              <code className="font-mono text-xs text-slate-900">encrypt publish &lt;artifact.secure&gt;</code>{' '}
              from the developer CLI.
            </p>
          ) : (
            <div className="overflow-x-auto">
              <table className="w-full text-left border-collapse text-xs">
                <thead>
                  <tr className="border-b border-slate-200 text-slate-600">
                    <th className="py-2 pr-3">Version</th>
                    <th className="py-2 pr-3">Seq</th>
                    <th className="py-2 pr-3">Size</th>
                    <th className="py-2 pr-3">Published</th>
                    <th className="py-2 pr-3">Status</th>
                    <th className="py-2 text-right">Action</th>
                  </tr>
                </thead>
                <tbody>
                  {releases.map((rel) => (
                    <tr key={rel.id} className="border-b border-slate-100 last:border-b-0">
                      <td className="py-2 pr-3 font-mono text-slate-900">{rel.version}</td>
                      <td className="py-2 pr-3 font-mono tabular-nums text-slate-700">{rel.sequence_number}</td>
                      <td className="py-2 pr-3 font-mono tabular-nums text-slate-600">
                        {formatBytes(rel.archive_size_bytes)}
                      </td>
                      <td className="py-2 pr-3 font-mono text-slate-500 whitespace-nowrap">
                        {formatDateTime(rel.created_at)}
                      </td>
                      <td className="py-2 pr-3">
                        <StatusText status={rel.status} />
                      </td>
                      <td className="py-2 text-right">
                        {isAdmin && rel.status === 'active' && (
                          <button
                            type="button"
                            onClick={() => void handleRevokeRelease(rel)}
                            className="text-red-700 hover:underline font-medium cursor-pointer"
                          >
                            Revoke
                          </button>
                        )}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            </div>
          )}
        </Modal>
      )}
    </div>
  );
}
