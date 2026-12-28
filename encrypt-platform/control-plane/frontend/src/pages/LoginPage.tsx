import { useState } from 'react';
import type { FormEvent } from 'react';
import { Lock } from 'lucide-react';
import { ControlPlaneApiClient, validateApiBaseUrl } from '../lib/api';
import type { LoginResponse } from '../types/api';

interface LoginPageProps {
  initialApiUrl: string;
  onAuthenticated: (apiUrl: string, session: LoginResponse) => void;
}

export function LoginPage({ initialApiUrl, onAuthenticated }: LoginPageProps) {
  const [apiUrl, setApiUrl] = useState(initialApiUrl);
  const [email, setEmail] = useState('');
  const [password, setPassword] = useState('');
  const [showServerField, setShowServerField] = useState(false);
  const [submitting, setSubmitting] = useState(false);
  const [error, setError] = useState<string | null>(null);

  async function handleSubmit(e: FormEvent) {
    e.preventDefault();
    setError(null);

    let normalizedUrl: string;
    try {
      normalizedUrl = validateApiBaseUrl(apiUrl);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Enter a valid HTTP or HTTPS API URL.');
      return;
    }

    setSubmitting(true);
    try {
      const client = new ControlPlaneApiClient(normalizedUrl, null);
      const session = await client.request<LoginResponse>('/admin/auth/login', {
        method: 'POST',
        body: {
          email: email.trim(),
          password,
          device_name: 'control-plane-web',
        },
      });
      setPassword('');
      onAuthenticated(normalizedUrl, session);
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Sign-in failed.');
    } finally {
      setSubmitting(false);
    }
  }

  return (
    <div className="min-h-screen bg-slate-50 flex flex-col justify-center items-center px-6 py-12">
      <div className="w-full max-w-md rounded-md border border-slate-200 bg-white p-8">
        <div className="flex items-center gap-2.5 text-slate-900">
          <Lock className="w-5 h-5" strokeWidth={1.75} />
          <h1 className="text-xl font-semibold tracking-tight">Encrypt Platform</h1>
        </div>
        <p className="mt-2 text-sm text-slate-600">
          Sign in to the licensing control plane with an account created via{' '}
          <code className="font-mono text-xs text-slate-800">php artisan encrypt:create-admin</code>.
        </p>

        <form onSubmit={handleSubmit} className="mt-6 space-y-4">
          <div>
            <label htmlFor="login-email" className="block text-xs font-medium text-slate-700 mb-1.5">
              Email address
            </label>
            <input
              id="login-email"
              type="email"
              required
              autoComplete="email"
              value={email}
              onChange={(e) => setEmail(e.target.value)}
              placeholder="operator@example.com"
              className="w-full rounded border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-1 focus:ring-slate-900"
            />
          </div>

          <div>
            <label htmlFor="login-password" className="block text-xs font-medium text-slate-700 mb-1.5">
              Password
            </label>
            <input
              id="login-password"
              type="password"
              required
              autoComplete="current-password"
              value={password}
              onChange={(e) => setPassword(e.target.value)}
              className="w-full rounded border border-slate-300 bg-white px-3 py-2 text-sm text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-1 focus:ring-slate-900"
            />
          </div>

          {showServerField ? (
            <div>
              <label htmlFor="api-base-url" className="block text-xs font-medium text-slate-700 mb-1.5">
                Control Plane API URL
              </label>
              <input
                id="api-base-url"
                type="url"
                required
                value={apiUrl}
                onChange={(e) => setApiUrl(e.target.value)}
                className="w-full font-mono rounded border border-slate-300 bg-white px-3 py-2 text-xs text-slate-900 focus:border-slate-900 focus:outline-none focus:ring-1 focus:ring-slate-900"
              />
            </div>
          ) : (
            <div className="flex items-center justify-between text-xs text-slate-500">
              <span className="truncate font-mono mr-2">{apiUrl}</span>
              <button
                type="button"
                onClick={() => setShowServerField(true)}
                className="text-slate-700 hover:text-slate-900 underline whitespace-nowrap shrink-0 cursor-pointer"
              >
                Change server
              </button>
            </div>
          )}

          {error && (
            <div
              role="alert"
              className="rounded border border-red-200 bg-red-50 px-3 py-2.5 text-xs text-red-900"
            >
              {error}
            </div>
          )}

          <button
            type="submit"
            disabled={submitting}
            className="w-full rounded bg-slate-900 px-4 py-2.5 text-sm font-medium text-white hover:bg-slate-800 disabled:opacity-50 transition-colors cursor-pointer"
          >
            {submitting ? 'Signing in…' : 'Sign in'}
          </button>
        </form>

        <p className="mt-6 text-xs text-slate-500 leading-relaxed">
          Session tokens are held in browser memory only and cleared when this tab closes.
        </p>
      </div>
    </div>
  );
}
