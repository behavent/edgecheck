## Contributing to EdgeCheck

Thanks for considering contributing — contributions of all kinds are welcome.

### Getting started

- **Clone & install**
  - `pnpm install`
- **Build everything**
  - `pnpm run build`
- **Run tests**
  - `pnpm test`
- **Run the demo UI**
  - `node scripts/setup-demo.mjs`
  - `cd examples/nextjs && pnpm dev`

### Project structure

- `packages/*`: core libraries (`@edgecheck/core`, `@edgecheck/types`, `@edgecheck/doh`, etc.).
- `deploy/diag-*`: reference diag endpoints (Cloudflare Worker, AWS Lambda).
- `examples/nextjs`: example browser UI wired to `@edgecheck/core`.

### Development workflow

- **TypeScript & linting**
  - Prefer strict, explicit types.
  - Keep public types in `@edgecheck/types` stable where possible.
  - Run `pnpm --filter @edgecheck/core test` before opening a PR when touching core.
- **Tests**
  - Add or update tests alongside behavioral changes.
  - Unit tests live under each package’s `test/` directory (Vitest).
- **Docs**
  - If you change detection behavior or scoring, please also update:
    - `docs/detection-model.md`
    - Any relevant README sections.

### What to work on

Good first contribution areas:

- Add or refine **heuristics** for:
  - DNS / captive portal anomalies.
  - Managed / corporate network classification.
  - Privacy relay / VPN indicators (without hard‑coding specific commercial brands unless we have strong, auditable rules).
- Improve the **Next.js example UI**:
  - Better explanations in the simple report.
  - Accessibility and mobile layout.
- Add **documentation**:
  - More examples for integrating `@edgecheck/core` in different stacks.
  - Guides for self‑hosting diag endpoints.

### PR guidelines

- Keep PRs **small and focused** where possible.
- Include:
  - A short description of the change.
  - Any user‑visible behavior changes.
  - Notes on testing (what you ran).
- Avoid introducing new runtime dependencies to core packages unless necessary; prefer small, well‑maintained libraries when you must.

### Reporting issues

When opening an issue, please include:

- Browser / runtime and OS.
- Whether you are using the example Next.js app or a custom integration.
- The **probe summary** from the report (`report.probeSummary`) where possible.
- Any relevant console/network errors (with secrets redacted).

