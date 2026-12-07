# TripSplit

Collaborative multi-stop trip planner with late-joiner-aware expense splitting, Supabase Authentication, membership-based Row Level Security, and minimum-transaction settlement.

**Live Demo:** https://cute-custard-849c8b.netlify.app *(sign up with any email or click **Load demo trip** after signing in)*

## Features

* **Real user accounts:** Supabase Authentication (email/password sign-in and sign-up) tying every user to a verified `auth.uid()` across devices.
* **Role-based access & RLS:** Membership-enforced PostgreSQL Row Level Security across trips, members, stops, expenses, and invite links. Only trip Admins can manage members, create/revoke invite links, or close trips.
* **Secure invitation links:** Cryptographic invite tokens (`ts_invites`) with 7-day expiry and usage tracking via `join_trip_with_token`.
* **Multi-stop route planning:** Add, edit, delete, insert-between, and atomically reorder stops (`swap_stop_orders` RPC) with per-leg travel modes, arrival/departure times, stay duration, and notes.
* **Late-joiner-aware expenses:** Equal (largest-remainder paise) and exact splits, categories, and day-based eligibility (`join_day <= expense_day <= leave_day`).
* **Live balances & settlement:** Paid vs. consumed breakdown, category and day-wise spending charts, and minimum-transaction debt simplification.
* **Pre-filled demo trip:** One-click **Load demo trip** creates a 5-stop Rajasthan itinerary with 4 members (including late-joiner Neha on Day 4) and 3 sample expenses.

## Extra Features Implemented Beyond Core Requirements

* **Database-side integrity triggers:** `trg_validate_expense` and `trg_validate_member` enforce share sums, non-negative paise amounts, valid trip-day bounds, and last-admin protection directly in PostgreSQL (cannot be bypassed via direct API calls).
* **Optimistic concurrency control & atomic reordering:** Every editable table carries a `version` column checked on update to prevent silent overwrites, and `swap_stop_orders` locks and swaps two stops in a single transaction.
* **Trip-scoped Realtime + polling fallback:** Subscribes to `trip_code`-filtered Postgres changes (cleaning up old channels on trip switch) with a 5-second polling fallback.

## Tech Stack

* **Frontend:** Plain HTML, CSS, and vanilla JavaScript (no build step)
* **Backend & Auth:** Supabase (PostgreSQL, Row Level Security, Auth, Realtime, PL/pgSQL RPCs & triggers)
* **Hosting:** Netlify (static site)

## Environment Variables

See `.env.example` and `config.example.js`. Because this is a zero-build static frontend, runtime keys live in a git-ignored `config.js` file (never commit `config.js`, `.env`, or any `service_role` / secret key):

* `SUPABASE_URL` — Your Supabase Project URL (`https://<project-ref>.supabase.co`)
* `SUPABASE_PUBLISHABLE_KEY` — Your Supabase publishable/anon key (safe for browser use with RLS enabled)

## Setup Steps

1. Create a Supabase project and enable **Email** under **Authentication → Sign In / Providers** (optionally toggle **Confirm email** OFF for instant demo sign-ups).
2. Open **SQL Editor** in Supabase, paste `schema.sql`, and click **Run** (select **Run and enable RLS** if prompted).
3. Copy `config.example.js` to `config.js` and fill in your `url` and `key` from **Project Settings → API Keys / Data API** (see `.env.example`).
4. Run locally with `npx serve .` or deploy the folder to Netlify / Vercel.

## Late-Joiner & Settlement Logic (Deterministic)

* **Money:** Stored in integer paise (`amount_paise`). **Equal split** uses largest-remainder: `base = floor(total / n)`, and the first `total mod n` participants (sorted by member UUID) receive `+1` paisa so shares always sum exactly to `amount_paise`.
* **Late joiners / leavers:** Default participants for an expense are members with `join_day <= expense_day <= leave_day` (`leave_day` inclusive). Out-of-range members are disabled by default; only an Admin can explicitly override and include them.
* **Settlement:** Uses an exact minimum-transaction solver (backtracking DFS) for up to 14 non-zero balances, with a greedy fallback for larger groups.

## Screenshots

Add screenshots of your Create Trip, Route, Expenses (late joiner), and Summary tabs to a `/screenshots` folder and link them here before final submission.