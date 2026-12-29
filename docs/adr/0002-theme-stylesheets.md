# ADR 0002 — System default theme and customisation stylesheet

- Status: accepted
- Date: 2026-12-29
- Deciders: product owner, frontend engineering, Lead

## Context

The web UI must be fully themeable without forking the templates. The product owner requires `custom.css` for customisations and a separate system default stylesheet, `style.css`. The application is server-rendered with no SPA build step, and every HTML surface — tenant portal, auth pages, platform admin and the public unsubscribe page — must share the same theming contract.

## Decision

- **`style.css` is the system default theme.** It ships with the application at `web/static/css/style.css`, is versioned with the app, defines the `--lc-*` design tokens and component/layout rules, and is always loaded first. It contains no deployment-specific branding.
- **`custom.css` is for customisations only.** It is an optional deployment-level override loaded after `style.css` on every HTML surface. Defaults belong in `style.css`; a deployment's overrides belong in `custom.css`. The file lives outside the repository at `LARCOMBE_CUSTOM_CSS` (for example `/opt/larcombe/theme/custom.css`) and is served same-origin at `/theme/custom.css`. No file means the system default applies alone.
- System rules sit in `@layer lc.style`; components use tokens and documented `data-lc-*` hooks, so a customisation can override by cascade without `!important`.
- Customisations are constrained by the same policy as the default: no inline styles, no remote imports or assets, self-hosted fonts at `/static/theme/`, size capped, validated, and operator-reviewed. A configuration switch restores the system default.

## Consequences

- Upgrades change `style.css` and add tokens/hooks with defaults; a deployment's `custom.css` is not overwritten.
- Tests assert that `style.css` loads first and `custom.css` last, that the default renders correctly without a `custom.css`, and that template linting rejects hard-coded design values or undocumented hooks.
- Implementation lands with the UI gates (G2 onward). ADR 0001 (compliance entry-point namespace) is unrelated.
