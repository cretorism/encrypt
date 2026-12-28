export class ApiClientError extends Error {
  readonly code: string;
  readonly status: number;
  readonly requestId: string;
  readonly details: Record<string, string[]>;

  constructor(
    code: string,
    message: string,
    status: number,
    requestId = '',
    details: Record<string, string[]> = {},
  ) {
    super(message);
    this.name = 'ApiClientError';
    this.code = code;
    this.status = status;
    this.requestId = requestId;
    this.details = details;
  }
}

export function getDefaultApiBaseUrl(): string {
  const envUrl = (import.meta as { env?: Record<string, string | undefined> }).env?.VITE_API_BASE_URL;
  return (envUrl && envUrl.trim() !== '' ? envUrl : 'http://127.0.0.1:8000/api/v1').replace(/\/+$/, '');
}

export function validateApiBaseUrl(raw: string): string {
  const trimmed = raw.trim().replace(/\/+$/, '');
  const parsed = new URL(trimmed);
  if (parsed.protocol !== 'http:' && parsed.protocol !== 'https:') {
    throw new Error('API URL must use http:// or https://');
  }
  return parsed.toString().replace(/\/+$/, '');
}

export interface RequestOptions {
  method?: 'GET' | 'POST' | 'PATCH' | 'DELETE';
  body?: unknown;
  query?: Record<string, string | number | undefined>;
}

export class ControlPlaneApiClient {
  private readonly baseUrl: string;
  private readonly token: string | null;
  private readonly onUnauthorized?: () => void;

  constructor(baseUrl: string, token: string | null, onUnauthorized?: () => void) {
    this.baseUrl = baseUrl.replace(/\/+$/, '');
    this.token = token;
    this.onUnauthorized = onUnauthorized;
  }

  async request<T>(path: string, options: RequestOptions = {}): Promise<T> {
    const url = new URL(`${this.baseUrl}${path.startsWith('/') ? path : `/${path}`}`);
    if (options.query) {
      for (const [k, v] of Object.entries(options.query)) {
        if (v !== undefined && v !== '') {
          url.searchParams.set(k, String(v));
        }
      }
    }

    const headers: Record<string, string> = {
      Accept: 'application/json',
      'X-Encrypt-Platform-Client': 'web/0.1.0',
    };

    if (this.token) {
      headers.Authorization = `Bearer ${this.token}`;
    }

    if (options.body !== undefined) {
      headers['Content-Type'] = 'application/json';
    }

    let response: Response;
    try {
      response = await fetch(url.toString(), {
        method: options.method ?? 'GET',
        headers,
        body: options.body !== undefined ? JSON.stringify(options.body) : undefined,
      });
    } catch {
      throw new ApiClientError(
        'NETWORK_ERROR',
        `Cannot reach Control Plane API at ${this.baseUrl}. Verify Laravel is running and CORS allows this origin.`,
        0,
      );
    }

    if (response.status === 204) {
      return undefined as T;
    }

    let payload: unknown = null;
    try {
      payload = await response.json();
    } catch {
      payload = null;
    }

    if (!response.ok) {
      const errObj =
        payload && typeof payload === 'object' && 'error' in payload
          ? (payload as { error?: { code?: string; message?: string; request_id?: string; details?: Record<string, string[]> } }).error
          : undefined;

      if (response.status === 401 && this.token && this.onUnauthorized) {
        this.onUnauthorized();
      }

      throw new ApiClientError(
        errObj?.code ?? `HTTP_${response.status}`,
        errObj?.message ?? `Request failed with status ${response.status}.`,
        response.status,
        errObj?.request_id ?? '',
        errObj?.details ?? {},
      );
    }

    return payload as T;
  }
}
