# SundayCircle — production build

SundayCircle is being built as a private, invite-only shared memory space. The current `index.html` is a visual landing-page prototype; backend features are not live yet.

## Planned stack
- Vite + React + TypeScript for the application
- Supabase Auth, Postgres, Row Level Security and private Storage
- Vercel for deployment
- Automated checks before releases

## Security rules
- Never put a Supabase `service_role` / secret key in browser code, Vercel client environment variables, or Git.
- The browser may use only the Supabase project URL and publishable/anon key. Database access is protected by RLS.
- Do not store passwords in SundayCircle tables. Supabase Auth handles credentials.
- Keep memory media in a private Storage bucket; issue short-lived signed URLs only after membership checks.
- Do not expose private circle content to non-members.

## Phase 1 — create the Supabase project
1. Create a Supabase project at https://supabase.com/dashboard.
2. Choose a strong unique database password and save it privately.
3. Open **SQL Editor → New query**.
4. Copy and run `supabase/migrations/0001_initial_schema.sql`.
5. Open **Project Settings → API** (or API Keys) and copy the Project URL and the publishable/anon key.
6. Keep the database password and any `service_role` / secret key private. Never send them in chat or commit them to GitHub.

## Phase 2 — local app environment
When the frontend is wired up, copy `.env.example` to `.env.local` and fill in:
- `VITE_SUPABASE_URL`
- `VITE_SUPABASE_ANON_KEY`

Add the same two browser-safe values to Vercel → Project → Settings → Environment Variables, then redeploy. Do not add a service-role key.

## Current status
- [x] Initial relational schema and indexes
- [x] RLS enabled on all application tables
- [x] Circle bootstrap and invite RPCs
- [ ] Apply migration to a real Supabase project
- [ ] Auth UI and session handling
- [ ] Private photo Storage bucket and Storage policies
- [ ] Circle, memory, comment and reaction UI
- [ ] Email invitation delivery and account recovery
- [ ] Automated tests, accessibility, abuse controls and production review

A feature is not complete until connected to the backend and tested with both allowed and denied access cases.
