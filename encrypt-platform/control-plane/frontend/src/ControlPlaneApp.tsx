import { useCallback, useMemo, useState } from 'react';
import {
  Boxes,
  FileKey2,
  KeyRound,
  LayoutDashboard,
  LogOut,
  ScrollText,
  Server,
  Users,
} from 'lucide-react';
import { ControlPlaneApiClient, getDefaultApiBaseUrl } from './lib/api';
import type { AuthUser, LoginResponse } from './types/api';
import { LoginPage } from './pages/LoginPage';
import { OverviewPage } from './pages/OverviewPage';
import { ProjectsPage } from './pages/ProjectsPage';
import { ClientsPage } from './pages/ClientsPage';
import { LicensesPage } from './pages/LicensesPage';
import { DeploymentsPage } from './pages/DeploymentsPage';
import { SigningKeysPage } from './pages/SigningKeysPage';
import { AuditLogsPage } from './pages/AuditLogsPage';

type SectionId =
  | 'overview'
  | 'projects'
  | 'clients'
  | 'licenses'
  | 'deployments'
  | 'keys'
  | 'audit';

const NAV_ITEMS: { id: SectionId; label: string; icon: typeof LayoutDashboard }[] = [
  { id: 'overview', label: 'Overview', icon: LayoutDashboard },
  { id: 'projects', label: 'Projects', icon: Boxes },
  { id: 'clients', label: 'Clients', icon: Users },
  { id: 'licenses', label: 'Licenses', icon: FileKey2 },
  { id: 'deployments', label: 'Deployments', icon: Server },
  { id: 'keys', label: 'Keys & Tokens', icon: KeyRound },
  { id: 'audit', label: 'Audit Logs', icon: ScrollText },
];

export function ControlPlaneApp() {
  const [apiUrl, setApiUrl] = useState<string>(() => getDefaultApiBaseUrl());
  const [token, setToken] = useState<string | null>(null);
  const [user, setUser] = useState<AuthUser | null>(null);
  const [section, setSection] = useState<SectionId>('overview');

  const clearSession = useCallback(() => {
    setToken(null);
    setUser(null);
    setSection('overview');
  }, []);

  const api = useMemo(
    () => new ControlPlaneApiClient(apiUrl, token, clearSession),
    [apiUrl, token, clearSession],
  );

  const handleAuthenticated = useCallback((nextApiUrl: string, session: LoginResponse) => {
    setApiUrl(nextApiUrl);
    setToken(session.token);
    setUser(session.user);
    setSection('overview');
  }, []);

  const handleSignOut = useCallback(async () => {
    try {
      await api.request('/admin/auth/logout', { method: 'POST' });
    } catch {
      // Clear local session regardless of network outcome.
    } finally {
      clearSession();
    }
  }, [api, clearSession]);

  if (!token || !user) {
    return <LoginPage initialApiUrl={apiUrl} onAuthenticated={handleAuthenticated} />;
  }

  return (
    <div className="min-h-screen bg-slate-50 text-slate-900 flex flex-col md:flex-row">
      <aside className="w-full md:w-60 shrink-0 border-b md:border-b-0 md:border-r border-slate-200 bg-white flex flex-col">
        <div className="px-5 py-4 border-b border-slate-200">
          <div className="text-base font-semibold tracking-tight text-slate-900 whitespace-nowrap">
            Encrypt Platform
          </div>
        </div>

        <nav className="flex-1 p-3 flex md:flex-col gap-1 overflow-x-auto">
          {NAV_ITEMS.map((item) => {
            const Icon = item.icon;
            const active = section === item.id;
            return (
              <button
                key={item.id}
                type="button"
                onClick={() => setSection(item.id)}
                className={`flex items-center gap-2.5 rounded px-3 py-2 text-sm whitespace-nowrap shrink-0 transition-colors cursor-pointer ${
                  active
                    ? 'bg-slate-900 text-white font-medium'
                    : 'text-slate-600 hover:bg-slate-100 hover:text-slate-900'
                }`}
              >
                <Icon className="w-4 h-4 shrink-0" strokeWidth={1.75} />
                <span>{item.label}</span>
              </button>
            );
          })}
        </nav>

        <div className="border-t border-slate-200 p-4 hidden md:block">
          <div className="text-xs font-medium text-slate-900 truncate">{user.name}</div>
          <div className="text-xs text-slate-500 truncate">
            {user.role} · {user.email}
          </div>
          <button
            type="button"
            onClick={() => void handleSignOut()}
            className="mt-3 w-full inline-flex items-center justify-center gap-1.5 rounded border border-slate-300 px-3 py-1.5 text-xs font-medium text-slate-700 hover:bg-slate-50 cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign out
          </button>
        </div>
      </aside>

      <div className="flex-1 min-w-0 flex flex-col">
        <header className="border-b border-slate-200 bg-white px-6 py-3 flex items-center justify-between gap-4">
          <div className="text-xs text-slate-500 truncate font-mono">
            Control Plane / {NAV_ITEMS.find((n) => n.id === section)?.label}
          </div>
          <button
            type="button"
            onClick={() => void handleSignOut()}
            className="md:hidden inline-flex items-center gap-1.5 text-xs font-medium text-slate-700 whitespace-nowrap shrink-0 cursor-pointer"
          >
            <LogOut className="w-3.5 h-3.5" />
            Sign out
          </button>
          <span className="hidden md:inline text-xs text-slate-500 font-mono truncate max-w-xs">
            {apiUrl}
          </span>
        </header>

        <main className="flex-1 min-w-0 px-6 py-8 max-w-6xl w-full mx-auto">
          {section === 'overview' && (
            <OverviewPage api={api} onNavigate={(t) => setSection(t as SectionId)} />
          )}
          {section === 'projects' && <ProjectsPage api={api} role={user.role} />}
          {section === 'clients' && <ClientsPage api={api} role={user.role} />}
          {section === 'licenses' && <LicensesPage api={api} role={user.role} />}
          {section === 'deployments' && <DeploymentsPage api={api} role={user.role} />}
          {section === 'keys' && <SigningKeysPage api={api} role={user.role} />}
          {section === 'audit' && <AuditLogsPage api={api} />}
        </main>
      </div>
    </div>
  );
}
