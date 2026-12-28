export type UserRole = 'owner' | 'admin' | 'operator' | 'viewer';

export interface AuthUser {
  id: string;
  name: string;
  email: string;
  role: UserRole;
  last_login_at?: string | null;
}

export interface LoginResponse {
  token: string;
  expires_at: string | null;
  user: AuthUser;
}

export interface Paginated<T> {
  data: T[];
  current_page: number;
  last_page: number;
  per_page: number;
  total: number;
}

export interface DashboardSummary {
  counts: {
    projects: number;
    clients: number;
    releases: number;
    licenses_active: number;
    licenses_revoked: number;
    installations_active: number;
    deployments_running: number;
    leases_expiring_soon: number;
  };
  recent_audits: AuditLogRecord[];
  server_time: string;
}

export interface ProjectRecord {
  id: string;
  slug: string;
  name: string;
  framework: string;
  default_php_version: string;
  default_tmpfs_mb: number;
  description: string | null;
  status: 'active' | 'archived';
  releases_count?: number;
  licenses_count?: number;
  created_at: string;
  updated_at: string;
}

export interface ReleaseRecord {
  id: string;
  project_id: string;
  version: string;
  sequence_number: number;
  spec_version: string;
  signing_key_id: string;
  archive_sha256_hex: string;
  archive_size_bytes: number;
  status: 'active' | 'deprecated' | 'revoked';
  created_at: string;
  revoked_at: string | null;
}

export interface ClientRecord {
  id: string;
  name: string;
  company: string | null;
  contact_email: string;
  notes: string | null;
  status: 'active' | 'inactive';
  licenses_count?: number;
  created_at: string;
  updated_at: string;
}

export interface LicenseRecord {
  id: string;
  project_id: string;
  client_id: string;
  label: string;
  key_prefix: string;
  status: 'active' | 'suspended' | 'revoked' | 'expired';
  expires_at: string | null;
  lease_ttl_seconds: number;
  grace_period_seconds: number;
  max_installations: number;
  min_sequence_number: number;
  features_json: string;
  installations_count?: number;
  project?: { id: string; slug: string; name: string };
  client?: { id: string; name: string; company?: string | null };
  created_at: string;
  revoked_at: string | null;
}

export interface IssuedLicenseResponse {
  data: LicenseRecord;
  license_key: string;
  notice: string;
}

export interface DeploymentRecord {
  id: string;
  installation_id: string;
  release_id: string;
  state: 'starting' | 'running' | 'degraded' | 'stopping' | 'stopped' | 'revoked';
  listen_addr: string;
  uptime_seconds: number;
  last_heartbeat_at: string | null;
  last_error_code: string | null;
  updated_at: string;
  installation?: {
    id: string;
    hostname: string;
    os_info: string;
    arch: string;
    runtime_version: string;
    status: 'active' | 'revoked';
    last_seen_at: string | null;
    license?: {
      id: string;
      label: string;
      status: string;
      project?: { id: string; slug: string; name: string };
      client?: { id: string; name: string };
    };
  };
  release?: { id: string; version: string; sequence_number: number; status: string };
}

export interface InstallationRecord {
  id: string;
  license_id: string;
  hostname: string;
  os_info: string;
  arch: string;
  runtime_version: string;
  status: 'active' | 'revoked';
  last_ip: string | null;
  last_seen_at: string | null;
  created_at: string;
  revoked_at: string | null;
  license?: {
    id: string;
    label: string;
    status: string;
    project?: { id: string; slug: string; name: string };
    client?: { id: string; name: string };
  };
}

export interface LeaseRecord {
  id: string;
  license_id: string;
  installation_id: string;
  release_id: string;
  issued_at: string;
  renew_after: string;
  expires_at: string;
  grace_period_seconds: number;
  signing_key_id: string;
  status: 'active' | 'superseded' | 'revoked' | 'expired';
  license?: { id: string; label: string };
  installation?: { id: string; hostname: string; status: string };
  release?: { id: string; version: string; sequence_number: number };
}

export interface SigningKeyRecord {
  id: string;
  key_id: string;
  purpose: 'release_signing' | 'licensing_signing' | 'server_kek';
  algorithm: 'Ed25519' | 'X25519';
  public_key_b64: string;
  label: string;
  status: 'active' | 'deprecated' | 'revoked';
  created_at: string;
  revoked_at: string | null;
}

export interface DevTokenResponse {
  token: string;
  abilities: string[];
  expires_at: string;
}

export interface AuditLogRecord {
  id: string;
  actor_type: 'user' | 'cli' | 'runtime' | 'system';
  actor_id?: string | null;
  action: string;
  resource_type: string;
  resource_id: string | null;
  ip_address: string | null;
  metadata_json?: string;
  created_at: string;
}
