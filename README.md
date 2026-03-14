# Rond Tasks

Role-aware task management platform built as a full-stack monorepo.

This project demonstrates a practical backend-first approach to secure task workflows:
- cookie-based JWT session auth
- CSRF protection for write operations
- RBAC with `USER` and `ADMIN` roles
- strict request validation with Zod
- predictable data modeling with Prisma + PostgreSQL

## Suggested GitHub Name And Description

Suggested project name:
- `TaskOrbit`

Suggested repository name:
- `taskorbit`

Suggested GitHub description:
- `A full-stack task management app with secure cookie-based JWT auth, CSRF protection, role-based access control, and a TypeScript monorepo architecture.`

Alternative names:
- `TaskFlow`
- `BoardPilot`
- `OrbitTasks`

## Project Approach

The project is designed around three core goals:

1. Security-first defaults for session handling and mutation endpoints.
2. Clear role boundaries between regular users and administrators.
3. Fast local onboarding with one repo, one database service, and simple scripts.

Implementation choices aligned to those goals:
- Sessions use JWT in `HttpOnly` cookies instead of localStorage tokens.
- Mutating requests require CSRF token header + CSRF cookie validation.
- API inputs are validated with Zod before any business logic.
- Data access is centralized through Prisma models and typed queries.

## Architecture

Monorepo layout:

```text
apps/
	api/    Express + TypeScript + Prisma
	web/    React + Vite + TypeScript
```

Core components:
- API: auth, task CRUD, admin user management, OpenAPI + Swagger UI.
- Web client: lightweight interface for authentication, task operations, and admin controls.
- Database: PostgreSQL with Prisma schema and migration support.

## Features

- Authentication
	- register, login, logout, current user endpoint
	- JWT session cookie (`rond_session`)
- Authorization
	- `USER`: manage own tasks
	- `ADMIN`: access all tasks + manage user roles
- Tasks
	- create, read, update, delete
	- status support: `TODO`, `IN_PROGRESS`, `DONE`
	- optional due date
- Security controls
	- CSRF token flow (`/auth/csrf-token`, header `X-CSRF-Token`)
	- CORS allowlist from `FRONTEND_URL`
	- Helmet hardening and rate limiting
	- Argon2 password hashing
- Developer experience
	- Prisma migrations + seed script for admin bootstrap
	- Swagger UI at `/api-docs`

## Tech Stack

- Backend: Express, TypeScript, Prisma, PostgreSQL, Zod
- Security/Auth: JWT, `HttpOnly` cookies, CSRF validation, Argon2
- Frontend: React 19, Vite, TypeScript
- Tooling: npm workspaces, Docker Compose, concurrently

## Quick Start

1. Copy environment file:

```powershell
Copy-Item .env.example .env
```

2. Update sensitive values in `.env`:
- `POSTGRES_PASSWORD`
- `JWT_SECRET`
- `SEED_ADMIN_PASSWORD`

3. Install and run:

```powershell
npm install
npm run db:up
npm run db:migrate
npm run db:seed
npm run dev
```

## Local Endpoints

- Frontend: `http://localhost:5173`
- API base: `http://localhost:4000/api/v1`
- OpenAPI JSON: `http://localhost:4000/openapi.json`
- Swagger UI: `http://localhost:4000/api-docs`

## API Surface

Auth:
- `GET /api/v1/auth/csrf-token`
- `POST /api/v1/auth/register`
- `POST /api/v1/auth/login`
- `POST /api/v1/auth/logout`
- `GET /api/v1/auth/me`

Tasks:
- `GET /api/v1/tasks`
- `POST /api/v1/tasks`
- `GET /api/v1/tasks/:id`
- `PATCH /api/v1/tasks/:id`
- `DELETE /api/v1/tasks/:id`

Admin:
- `GET /api/v1/users`
- `PATCH /api/v1/users/:id/role`

System:
- `GET /api/v1/health`

## Data Model

Primary entities:
- `User`: identity, role, secure password hash, timestamps
- `Task`: owner relation, title, optional description, status, optional due date

Indexes are configured for common lookups:
- user role
- task owner/status
- task due date

## Scripts

Root scripts:
- `npm run dev` - run API and web together
- `npm run build` - build both workspaces
- `npm run db:up` - start PostgreSQL container
- `npm run db:down` - stop services
- `npm run db:migrate` - apply Prisma migrations
- `npm run db:seed` - seed admin user

## Current Scope And Tradeoffs

- Focused on local development and interview-style deliverability.
- Uses cookie sessions + CSRF flow suitable for browser clients.
- Keeps UI intentionally minimal to prioritize backend behavior and security.

## Future Improvements

- Add automated tests (unit, integration, and e2e).
- Add refresh-token rotation and session invalidation store.
- Add pagination/filtering/sorting on task and user listings.
- Add CI pipeline for lint, typecheck, migration checks, and tests.
