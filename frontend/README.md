# HalluciNot frontend

Next.js App Router dashboard for the HalluciNot Python code auditor. The current screen supports ZIP/GitHub import, project selection, scan status/history, finding filters and PDF download using live backend APIs.

## Run

```powershell
npm ci
npm run dev
```

The API defaults to `http://localhost:8000`; set `NEXT_PUBLIC_API_URL` only when the backend is elsewhere. See the root README and [development guide](../docs/DEVELOPMENT.md) for PostgreSQL and backend setup.

## Verify

```powershell
npm run lint
npm run typecheck
npm run build
```

The API-backed flow has not yet been demonstrated against a live database. See [session checkpoint](../SESSION_CHECKPOINT.md).
