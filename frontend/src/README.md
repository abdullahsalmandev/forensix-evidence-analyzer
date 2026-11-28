The entry point installs routing and query providers. Pages compose layouts and shared UI.
Keep API calls in `services/`, query orchestration in `hooks/`, types in `types/`, and
class merging in `lib/`. Use `features/` for future domain modules, `assets/` for
bundled assets, `components/shared/` for reusable compositions, and `utils/` for
general helpers as they are needed. Vite serves `public/` for unbundled static assets.
