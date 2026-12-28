import { useCallback, useEffect, useState } from 'react';
import type { FormEvent } from 'react';
import { KeyRound, Plus } from 'lucide-react';
import { ControlPlaneApiClient } from '../lib/api';
import { canAdminister, formatDateTime } from '../lib/format';
import type { DevTokenResponse, Paginated, SigningKeyRecord, UserRole } from '../types/api';
import {
  EmptyState,
  ErrorNotice,
  Modal,
  PageHeader,
  SecretOnceModal,
  SkeletonRows,
  StatusText,
} from '../components/ui';

interface SigningKeysPageProps {
  api: ControlPlaneApiClient;
  role: UserRole;
}

export function SigningKeysPage({ api, role }: SigningKeysPageProps) {
  const [data, setData] = useState<Paginated<SigningKeyRecord> | null>(null);
  const [loading, setLoading] = useState(true);
  const [error, setError] = useState<string | null>(null);

  const [showRegister, setShowRegister] = useState(false);
  const [keyId, setKeyId] = useState('');
  const [purpose, setPurpose] = useState<'release_signing' | 'licensing_signing' | 'server_kek'>('release_signing');
  const [publicKeyB64, setPublicKeyB64] = useState('');
  const [label, setLabel] = useState('');
  const [saving, setSaving] = useState(false);
  const [formError, setFormError] = useState<string | null>(null);

  const [showTokenModal, setShowTokenModal] = useState(false);
  const [tokenName, setTokenName] = useState('');
  const [tokenDays, setTokenDays] = useState(90);
  const [mintedToken, setMintedToken] = useState<{ token: string; expiresAt: string } | null>(null);

  const isAdmin = canAdminister(role);

  const load = useCallback(async () => {
    setLoading(true);
    setError(null);
    try {
      setData(await api.request<Paginated<SigningKeyRecord>>('/admin/signing-keys'));
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to load signing keys.');
    } finally {
      setLoading(false);
    }
  }, [api]);

  useEffect(() => {
    void load();
  }, [load]);

  async function handleRegister(e: FormEvent) {
    e.preventDefault();
    setFormError(null);
    setSaving(true);
    const algorithm = purpose === 'server_kek' ? 'X25519' : 'Ed25519';
    try {
      await api.request('/admin/signing-keys', {
        method: 'POST',
        body: {
          key_id: keyId.trim(),
          purpose,
          algorithm,
          public_key_b64: publicKeyB64.trim(),
          label: label.trim(),
        },
      });
      setShowRegister(false);
      setKeyId('');
      setPublicKeyB64('');
      setLabel('');
      await load();
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to register public key.');
    } finally {
      setSaving(false);
    }
  }

  async function handleRevoke(record: SigningKeyRecord) {
    try {
      await api.request(`/admin/signing-keys/${record.id}/revoke`, { method: 'POST' });
      await load();
    } catch (err) {
      setError(err instanceof Error ? err.message : 'Failed to revoke key.');
    }
  }

  async function handleMintToken(e: FormEvent) {
    e.preventDefault();
    setFormError(null);
    setSaving(true);
    try {
      const res = await api.request<DevTokenResponse>('/admin/auth/dev-tokens', {
        method: 'POST',
        body: { name: tokenName.trim(), expires_in_days: Number(tokenDays) },
      });
      setShowTokenModal(false);
      setTokenName('');
      setMintedToken({ token: res.token, expiresAt: res.expires_at });
    } catch (err) {
      setFormError(err instanceof Error ? err.message : 'Failed to create CLI token.');
    } finally {
      setSaving(false);
    }
  }

  return (
    <div className="space-y-6">
      <PageHeader
        title="Keys & CLI Tokens"
        description="Public key registry (private keys never touch the database) and scoped tokens for the encrypt CLI."
        action={
          isAdmin && (
            <div className="flex items-center gap-2">
              <button
                type="button"
                onClick={() => {
                  setFormError(null);
                  setShowTokenModal(true);
                }}
                className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium text-slate-700 border border-slate-300 bg-white rounded hover:bg-slate-50 whitespace-nowrap cursor-pointer"
              >
                <KeyRound className="w-3.5 h-3.5" />
                New CLI token
              </button>
              <button
                type="button"
                onClick={() => {
                  setFormError(null);
                  setShowRegister(true);
                }}
                className="inline-flex items-center gap-1.5 px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800 whitespace-nowrap cursor-pointer"
              >
                <Plus className="w-3.5 h-3.5" />
                Register public key
              </button>
            </div>
          )
        }
      />

      {error && <ErrorNotice message={error} onRetry={() => void load()} />}

      {loading ? (
        <SkeletonRows rows={4} columns={5} />
      ) : !data || data.data.length === 0 ? (
        <EmptyState
          title="No public keys registered"
          description="Run php artisan encrypt:keygen on the control plane host to initialize the Server KEK and Licensing signing key."
        />
      ) : (
        <div className="overflow-x-auto border border-slate-200 bg-white rounded-md">
          <table className="w-full text-left border-collapse text-sm">
            <thead>
              <tr className="border-b border-slate-200 bg-slate-50 text-xs font-medium text-slate-600">
                <th className="px-4 py-2.5">Key ID</th>
                <th className="px-4 py-2.5">Label</th>
                <th className="px-4 py-2.5">Purpose</th>
                <th className="px-4 py-2.5">Algorithm</th>
                <th className="px-4 py-2.5">Created</th>
                <th className="px-4 py-2.5">Status</th>
                {isAdmin && <th className="px-4 py-2.5 text-right">Action</th>}
              </tr>
            </thead>
            <tbody>
              {data.data.map((k) => (
                <tr key={k.id} className="border-b border-slate-100 last:border-b-0 h-11 hover:bg-slate-50">
                  <td className="px-4 py-2 font-mono text-xs text-slate-900">{k.key_id}</td>
                  <td className="px-4 py-2 text-xs text-slate-700">{k.label}</td>
                  <td className="px-4 py-2 font-mono text-xs text-slate-600">{k.purpose}</td>
                  <td className="px-4 py-2 font-mono text-xs text-slate-600">{k.algorithm}</td>
                  <td className="px-4 py-2 font-mono text-xs text-slate-500 whitespace-nowrap tabular-nums">
                    {formatDateTime(k.created_at)}
                  </td>
                  <td className="px-4 py-2">
                    <StatusText status={k.status} />
                  </td>
                  {isAdmin && (
                    <td className="px-4 py-2 text-right">
                      {k.status !== 'revoked' && (
                        <button
                          type="button"
                          onClick={() => void handleRevoke(k)}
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
      )}

      {showRegister && (
        <Modal title="Register public key" onClose={() => setShowRegister(false)}>
          <form onSubmit={handleRegister} className="space-y-4">
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Key ID</label>
              <input
                type="text"
                required
                value={keyId}
                onChange={(e) => setKeyId(e.target.value)}
                placeholder="dev-release-2026-01"
                className="w-full font-mono rounded border border-slate-300 px-3 py-2 text-xs"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Purpose</label>
              <select
                value={purpose}
                onChange={(e) => setPurpose(e.target.value as typeof purpose)}
                className="w-full rounded border border-slate-300 bg-white px-3 py-2 text-sm"
              >
                <option value="release_signing">Release signing (Ed25519)</option>
                <option value="licensing_signing">Licensing signing (Ed25519)</option>
                <option value="server_kek">Server KEK (X25519)</option>
              </select>
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Label</label>
              <input
                type="text"
                required
                value={label}
                onChange={(e) => setLabel(e.target.value)}
                placeholder="Primary build workstation"
                className="w-full rounded border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">
                Public key (Base64 raw 32 bytes)
              </label>
              <textarea
                rows={2}
                required
                value={publicKeyB64}
                onChange={(e) => setPublicKeyB64(e.target.value)}
                className="w-full font-mono rounded border border-slate-300 px-3 py-2 text-xs"
              />
            </div>
            {formError && <p className="text-xs text-red-700">{formError}</p>}
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowRegister(false)}
                className="px-4 py-2 text-xs font-medium border border-slate-300 rounded hover:bg-slate-50 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={saving}
                className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
              >
                {saving ? 'Registering…' : 'Register key'}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {showTokenModal && (
        <Modal title="Create developer CLI token" onClose={() => setShowTokenModal(false)}>
          <form onSubmit={handleMintToken} className="space-y-4">
            <p className="text-xs text-slate-600">
              Scoped strictly to <code className="font-mono">project:read</code> and{' '}
              <code className="font-mono">release:publish</code>. Cannot access admin endpoints.
            </p>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Token name</label>
              <input
                type="text"
                required
                value={tokenName}
                onChange={(e) => setTokenName(e.target.value)}
                placeholder="ubuntu-i3-workstation"
                className="w-full rounded border border-slate-300 px-3 py-2 text-sm"
              />
            </div>
            <div>
              <label className="block text-xs font-medium text-slate-700 mb-1">Expiration (days)</label>
              <input
                type="number"
                min={1}
                max={365}
                required
                value={tokenDays}
                onChange={(e) => setTokenDays(Number(e.target.value))}
                className="w-full font-mono rounded border border-slate-300 px-3 py-2 text-xs tabular-nums"
              />
            </div>
            {formError && <p className="text-xs text-red-700">{formError}</p>}
            <div className="flex justify-end gap-2 pt-2">
              <button
                type="button"
                onClick={() => setShowTokenModal(false)}
                className="px-4 py-2 text-xs font-medium border border-slate-300 rounded hover:bg-slate-50 cursor-pointer"
              >
                Cancel
              </button>
              <button
                type="submit"
                disabled={saving}
                className="px-4 py-2 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800 disabled:opacity-50 cursor-pointer"
              >
                {saving ? 'Creating…' : 'Create token'}
              </button>
            </div>
          </form>
        </Modal>
      )}

      {mintedToken && (
        <SecretOnceModal
          title="Developer CLI token created"
          secretLabel="Scoped Bearer token (shown once)"
          secretValue={mintedToken.token}
          notice={`Copy this token now for encrypt login. It expires on ${formatDateTime(mintedToken.expiresAt)} and cannot be retrieved again.`}
          onClose={() => setMintedToken(null)}
        />
      )}
    </div>
  );
}
