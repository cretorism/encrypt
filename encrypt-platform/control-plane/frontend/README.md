# Control Plane Frontend (React 19 + TypeScript + Vite)

**Status:** Stage 3 Implemented (real Laravel `/api/v1/admin/*` integration, zero mock data)

## Stack
- React 19 + TypeScript + Vite + Tailwind CSS v4
- Fonts: `Plus Jakarta Sans` + `IBM Plex Mono` (`tabular-nums`)
- Auth: Sanctum `Authorization: Bearer` token held **strictly in React memory** (never persisted to `localStorage` or `sessionStorage`)

## Implemented Pages (`src/pages/`)
- `LoginPage` — Real Sanctum sign-in + configurable Control Plane API URL
- `OverviewPage` — Live counts and recent audit events (`/admin/dashboard/summary`)
- `ProjectsPage` — Project CRUD, archival, nested release inspection, release revocation
- `ClientsPage` — Searchable client directory and creation
- `LicensesPage` — Filterable license table, issuance with one-time plaintext key modal, suspend/activate/revoke
- `DeploymentsPage` — Deployments, enrolled installations (with revoke), and 14-day lease history
- `SigningKeysPage` — Public key registry (register/revoke) and scoped developer CLI token minting (shown once)
- `AuditLogsPage` — Paginated, filterable append-only audit trail

## Local Setup & Build (Ubuntu)

```bash
cd control-plane/frontend
cp .env.example .env
# Set VITE_API_BASE_URL (e.g. http://127.0.0.1:8000/api/v1 or https://license.example.com/api/v1)
npm install
npm run dev      # http://127.0.0.1:5173
npm run build    # outputs static SPA to dist/
```
