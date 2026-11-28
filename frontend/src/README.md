# Frontend conventions

- `navigation/routes.ts` owns route paths and sidebar labels, grouping, icons, and module purpose.
- `layouts/` owns the application shell and case route boundary. `pages/` composes workspace
  views and keeps product-specific copy close to the route that uses it.
- `components/ui/` contains reusable controls, panels, state presentations, overlays, and
  accessibility patterns. Accept standard native props where possible and style through
  semantic theme tokens. `components/shared/` assembles these primitives for the workbench.
- `index.css` defines semantic Tailwind tokens and density styles. Use the accent for actionable
  or selected UI, reserve status colors for status, and always pair them with a text label.
- `hooks/useSystemHealth.ts` owns TanStack Query server state. `services/api.ts` defines the
  fetch boundary and validates the three public status responses.
- UI preferences live in their own React context. Store only sidebar, density, and timezone
  preferences in localStorage. Use the browser timezone for local display and UTC by default.
- `features/cases/` defines the future case context boundary. Populate it from authorized
  server data when available. Keep raw route parameters separate from verified case context.
