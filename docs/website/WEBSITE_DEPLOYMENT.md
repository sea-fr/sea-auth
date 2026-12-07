# Sea Auth Website & Documentation Deployment Guide

The Sea Auth official website and documentation portal (`src/website/`) build to a **pure static bundle** (`dist/`) via Vite 8 + React 19 + Tailwind CSS v4 with zero server runtime requirement.

---

## 1. Local Development & Production Build

```bash
# Start local development server (port 3000)
npm run dev

# Run strict TypeScript type-checking across website + all 45 workspace packages
npm run lint

# Run unit, integration, and documentation snippet verification tests
npm run test

# Build packages and optimized static website bundle to dist/
npm run build:packages
npm run build

# Preview the production static build locally
npm run preview
```

---

## 2. Cloudflare Pages Deployment (Primary Target)

Cloudflare Pages natively hosts Sea Auth's static bundle with ultra-fast global edge caching, HTTP/3, and automatic SSL.

### A. Automatic Git Integration (Dashboard)
1. Go to the **Cloudflare Dashboard** → **Workers & Pages** → **Create application** → **Pages** → **Connect to Git**.
2. Select your repository (`github.com/budhijokos/sea-auth`).
3. Set the following build settings:
   - **Framework preset**: `Vite` (or `None`)
   - **Build command**: `npm run build`
   - **Build output directory**: `dist`
   - **Root directory**: `/`
4. Set **Environment variables** (under **Settings** → **Environment variables**):
   - `NODE_VERSION`: `22` (also pinned in `.nvmrc` and `packageManager: "npm@10.9.2"` in `package.json`)
5. Click **Save and Deploy**.

### B. Command-Line Deployment (Wrangler CLI)
You can deploy directly using Wrangler from the repository root:
```bash
# 1. Build packages and static assets
npm run build:packages
npm run build

# 2. Deploy dist/ directly to Cloudflare Pages
npx wrangler pages deploy dist --project-name=sea-auth
```

### C. Cloudflare Routing, MIME & Security Configuration
- **SPA Fallback Routing**: Handled by `public/_redirects` (`/* /index.html 200`), ensuring all deep links (`/docs/*`, `/workbench`) resolve without 404 errors.
- **Security & Caching Headers**: Configured in `public/_headers` (immutable 1-year cache on `/assets/*`, proper `text/plain; charset=utf-8` + CORS for `/llm.txt` & `/llm-full.txt`, and strict security headers `X-Content-Type-Options: nosniff`, `X-Frame-Options: SAMEORIGIN`, `Referrer-Policy: strict-origin-when-cross-origin`).
- **Project Configuration**: Declared in `wrangler.json` (`pages_build_output_dir: "dist"`).
- **Node.js Version**: Pinned to `22` in `.nvmrc` for modern Node.js 22 LTS execution.

### D. Automated GitHub Actions Deployment
A production deployment workflow is provided in `.github/workflows/deploy-cloudflare.yml`. To enable automated deployments on push to `main`:
1. Add `CLOUDFLARE_API_TOKEN` and `CLOUDFLARE_ACCOUNT_ID` in your repository secrets.
2. Every push to `main` will build and publish `dist/` directly to your Cloudflare Pages project.

### E. Troubleshooting: Error `pnpm run build` (`packageManager` mismatch / Exit code 1 atau 126)
- **Penyebab**: Pada log build Cloudflare Pages terlihat baris `Executing user command: pnpm run build` diikuti error:
  - `This project is configured to use npm because /opt/buildhome/repo/package.json has a "packageManager" field` (Exit code `1`), atau
  - `No preset version installed for command pnpm` (Exit code `126`).
  Hal ini terjadi karena **Build command** di pengaturan **Cloudflare Pages Dashboard** masih terisi `pnpm run build`, padahal repositori Sea Auth menggunakan **npm** (`package-lock.json` dan `packageManager: "npm@10.9.2"`). File `wrangler.json` tidak dapat menimpa Build command dari dashboard Cloudflare Pages.
- **Langkah Wajib di Cloudflare Dashboard**:
  1. Buka **Cloudflare Dashboard** → **Workers & Pages**.
  2. Pilih proyek **`sea-auth`**.
  3. Masuk ke **Settings** → **Build & deployments** (atau **Builds & deployments**) → klik **Edit configurations** pada bagian **Build configurations**.
  4. Ubah **Build command** dari `pnpm run build` menjadi:
     ```bash
     npm run build
     ```
  5. Pastikan **Build output directory** tetap:
     ```text
     dist
     ```
  6. Klik **Save**, lalu buka tab **Deployments** dan klik **Retry deployment**.

---

## 3. Other Static Hosting Providers

### Vercel
- **Framework Preset**: Vite
- **Build command**: `npm run build`
- **Output directory**: `dist`
- **SPA Routing & Security Headers**: Pre-configured in `vercel.json`.

### Netlify
- **Build command**: `npm run build`
- **Publish directory**: `dist`
- **SPA Routing**: Handled automatically by `public/_redirects`.

### GitHub Pages
- If hosting at a custom domain, add a `public/CNAME` file and deploy `dist/` via `actions/deploy-pages`.
- If hosting under a repository subpath (`/sea-auth/`), set `base: '/sea-auth/'` in `vite.config.ts` prior to building.

---

## 4. Canonical Domain, SEO & AI-Native Endpoint Checklist

1. **Primary Canonical Domain**: `https://sea-auth.pages.dev` (Cloudflare Pages with `functions/_middleware.ts` edge content negotiation for `Accept: text/markdown`).
2. **Pre-Rendered Static HTML Routes**: `npm run build` automatically runs `scripts/generate-ai-docs.ts --prerender`, producing static HTML with embedded semantic `<article>` and JSON-LD for all 33 `/docs/<slug>/index.html` routes and `/ai/index.html`.
3. **Verify Static SEO & AI-Agent Native Endpoints**:
   - `https://sea-auth.pages.dev/robots.txt`
   - `https://sea-auth.pages.dev/sitemap.xml`
   - `https://sea-auth.pages.dev/ai` (AI Agent Hub)
   - `https://sea-auth.pages.dev/SKILL.md` (Agent Skills Manifest)
   - `https://sea-auth.pages.dev/llms.txt` & `https://sea-auth.pages.dev/llm.txt` (Compact Master Index)
   - `https://sea-auth.pages.dev/llms-full.txt` & `https://sea-auth.pages.dev/llm-full.txt` (Complete Corpus)
   - `https://sea-auth.pages.dev/api-index.json` & `https://sea-auth.pages.dev/packages.json` (45-Package `.d.ts` Symbol Contracts)
   - `https://sea-auth.pages.dev/AGENTS.md`, `https://sea-auth.pages.dev/.cursorrules`, `https://sea-auth.pages.dev/CLAUDE.md`
   - `https://sea-auth.pages.dev/docs/introduction.md` (Per-Page Markdown) & `https://sea-auth.pages.dev/packages/sea-auth.md` (Per-Package Contract)
   - `https://sea-auth.pages.dev/favicon.svg` & `https://sea-auth.pages.dev/og-image.svg`
4. **Public GitHub Repository**:
   - Monorepo package repository URLs and website navigation point to `https://github.com/sea-fr/sea-auth`.

