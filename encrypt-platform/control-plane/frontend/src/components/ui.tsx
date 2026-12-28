import type { ReactNode } from 'react';
import { Check, Copy, X } from 'lucide-react';
import { useState } from 'react';

export function PageHeader({
  title,
  description,
  action,
}: {
  title: string;
  description?: string;
  action?: ReactNode;
}) {
  return (
    <div className="flex flex-wrap items-end justify-between gap-4 pb-6 border-b border-slate-200">
      <div>
        <h1 className="text-2xl font-semibold tracking-tight text-slate-900">{title}</h1>
        {description && <p className="mt-1 text-sm text-slate-600">{description}</p>}
      </div>
      {action && <div className="flex items-center gap-2 shrink-0">{action}</div>}
    </div>
  );
}

const STATUS_COLOR_MAP: Record<string, string> = {
  active: 'text-emerald-700',
  running: 'text-emerald-700',
  suspended: 'text-amber-700',
  deprecated: 'text-amber-700',
  degraded: 'text-amber-700',
  starting: 'text-slate-700',
  stopping: 'text-amber-700',
  stopped: 'text-slate-600',
  archived: 'text-slate-500',
  inactive: 'text-slate-500',
  superseded: 'text-slate-500',
  revoked: 'text-red-700',
  expired: 'text-red-700',
};

export function StatusText({ status }: { status: string }) {
  const color = STATUS_COLOR_MAP[status.toLowerCase()] ?? 'text-slate-700';
  const label = status.charAt(0).toUpperCase() + status.slice(1).toLowerCase();
  return <span className={`text-xs font-medium ${color}`}>{label}</span>;
}

export function ErrorNotice({ message, onRetry }: { message: string; onRetry?: () => void }) {
  return (
    <div
      role="alert"
      className="flex flex-wrap items-center justify-between gap-3 rounded-md border border-red-200 bg-red-50 px-4 py-3 text-sm text-red-900"
    >
      <span>{message}</span>
      {onRetry && (
        <button
          type="button"
          onClick={onRetry}
          className="px-3 py-1.5 text-xs font-medium text-red-900 border border-red-300 rounded hover:bg-red-100 whitespace-nowrap shrink-0 cursor-pointer"
        >
          Retry
        </button>
      )}
    </div>
  );
}

export function EmptyState({
  title,
  description,
  action,
}: {
  title: string;
  description: string;
  action?: ReactNode;
}) {
  return (
    <div className="rounded-md border border-slate-200 bg-white px-6 py-12 text-center">
      <h3 className="text-sm font-semibold text-slate-900">{title}</h3>
      <p className="mt-1 text-sm text-slate-500 max-w-md mx-auto">{description}</p>
      {action && <div className="mt-5 flex justify-center">{action}</div>}
    </div>
  );
}

export function SkeletonRows({ rows = 5, columns = 5 }: { rows?: number; columns?: number }) {
  return (
    <div className="overflow-x-auto border border-slate-200 bg-white rounded-md">
      <table className="w-full text-left border-collapse">
        <tbody>
          {Array.from({ length: rows }).map((_, rIdx) => (
            <tr key={rIdx} className="border-b border-slate-100 last:border-b-0 h-11">
              {Array.from({ length: columns }).map((__, cIdx) => (
                <td key={cIdx} className="px-4 py-2.5">
                  <div className="h-3.5 w-3/4 rounded bg-slate-100 animate-pulse" />
                </td>
              ))}
            </tr>
          ))}
        </tbody>
      </table>
    </div>
  );
}

export function Modal({
  title,
  onClose,
  children,
}: {
  title: string;
  onClose: () => void;
  children: ReactNode;
}) {
  return (
    <div className="fixed inset-0 z-50 flex items-center justify-center bg-slate-900/40 p-4">
      <div
        role="dialog"
        aria-modal="true"
        aria-label={title}
        className="w-full max-w-lg rounded-md border border-slate-200 bg-white shadow-lg"
      >
        <div className="flex items-center justify-between border-b border-slate-200 px-5 py-3.5">
          <h2 className="text-base font-semibold text-slate-900">{title}</h2>
          <button
            type="button"
            onClick={onClose}
            aria-label="Close dialog"
            className="p-1 text-slate-500 hover:text-slate-900 rounded cursor-pointer"
          >
            <X className="w-4 h-4" />
          </button>
        </div>
        <div className="p-5">{children}</div>
      </div>
    </div>
  );
}

export function SecretOnceModal({
  title,
  secretLabel,
  secretValue,
  notice,
  onClose,
}: {
  title: string;
  secretLabel: string;
  secretValue: string;
  notice: string;
  onClose: () => void;
}) {
  const [copied, setCopied] = useState(false);

  async function handleCopy() {
    try {
      await navigator.clipboard.writeText(secretValue);
      setCopied(true);
      setTimeout(() => setCopied(false), 2000);
    } catch {
      setCopied(false);
    }
  }

  return (
    <Modal title={title} onClose={onClose}>
      <p className="text-sm text-amber-800 bg-amber-50 border border-amber-200 rounded px-3.5 py-2.5">
        {notice}
      </p>
      <div className="mt-4">
        <label className="block text-xs font-medium text-slate-600 mb-1.5">{secretLabel}</label>
        <div className="flex items-center gap-2">
          <input
            type="text"
            readOnly
            value={secretValue}
            onFocus={(e) => e.currentTarget.select()}
            className="flex-1 min-w-0 font-mono text-xs bg-slate-50 border border-slate-300 rounded px-3 py-2 text-slate-900"
          />
          <button
            type="button"
            onClick={handleCopy}
            className="inline-flex items-center gap-1.5 px-3 py-2 text-xs font-medium bg-slate-900 text-white rounded hover:bg-slate-800 whitespace-nowrap shrink-0 cursor-pointer"
          >
            {copied ? <Check className="w-3.5 h-3.5" /> : <Copy className="w-3.5 h-3.5" />}
            {copied ? 'Copied' : 'Copy'}
          </button>
        </div>
      </div>
      <div className="mt-5 flex justify-end">
        <button
          type="button"
          onClick={onClose}
          className="px-4 py-2 text-xs font-medium text-slate-700 border border-slate-300 rounded hover:bg-slate-50 whitespace-nowrap cursor-pointer"
        >
          I have saved this value
        </button>
      </div>
    </Modal>
  );
}

export function Pagination({
  currentPage,
  lastPage,
  total,
  onPageChange,
}: {
  currentPage: number;
  lastPage: number;
  total: number;
  onPageChange: (page: number) => void;
}) {
  if (lastPage <= 1) {
    return (
      <div className="mt-3 text-xs text-slate-500 tabular-nums">
        {total} {total === 1 ? 'record' : 'records'}
      </div>
    );
  }

  return (
    <div className="mt-3 flex items-center justify-between text-xs text-slate-600">
      <span className="tabular-nums">
        Page {currentPage} of {lastPage} · {total} total
      </span>
      <div className="flex items-center gap-2">
        <button
          type="button"
          disabled={currentPage <= 1}
          onClick={() => onPageChange(currentPage - 1)}
          className="px-3 py-1.5 border border-slate-300 rounded hover:bg-slate-50 disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
        >
          Previous
        </button>
        <button
          type="button"
          disabled={currentPage >= lastPage}
          onClick={() => onPageChange(currentPage + 1)}
          className="px-3 py-1.5 border border-slate-300 rounded hover:bg-slate-50 disabled:opacity-40 cursor-pointer disabled:cursor-not-allowed"
        >
          Next
        </button>
      </div>
    </div>
  );
}
