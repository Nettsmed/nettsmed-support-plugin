# Changelog

All notable changes to this project will be documented in this file.

The format is based on [Keep a Changelog](https://keepachangelog.com/),
and this project adheres to [Semantic Versioning](https://semver.org/).

## [Unreleased]

### Changed

- The `simpel_admin` role no longer gets `edit_files` or `unfiltered_upload`.
  Both let a user run code or upload any file type, and `nettsmed-admin-google`
  counts them as administrator rights, so customer admins holding them would be
  stopped by the Google-only gate. The role is rebuilt on every `init`, so the
  change reaches every site on update. (TSK-22529)

- The Min side SSO 403 page no longer tells blocked users to "log in with an
  administrator account" — `simpel_admin` customers also pass the gate, so the
  message now points them to a site administrator instead. (TSK-19523)
- `show_key_missing_notice()` reads the `AGENCY_CAPABILITY` constant instead of
  hardcoding `manage_options`. No behaviour change — the constant is
  `manage_options`. (TSK-19523)

## [1.12.1] - 2026-07-28

### Fixed

- Min side SSO now works for customers: the default required capability is
  `edit_users` instead of `manage_options`. The `simpel_admin` role this plugin
  gives customers deliberately lacks `manage_options`, so every customer hit
  the 403 "Logg inn med en administratorkonto" wall on `?minside_sso=start`.
  `edit_users` covers administrator and `simpel_admin` but not
  editor/author/subscriber, so member users on client sites are still rejected.
  The capability remains overridable per site via the
  `minside_sso_required_capability` filter.
- The `minside_sso_required_capability` filter now applies to every Min side
  gate — admin-bar button, the Nettsmed admin menu, the landing page and the
  admin-post launch flow — not only the SP-initiated `?minside_sso=start` path.
  Previously a role allowed through the filter could complete SSO from Min side
  but had no entry point from wp-admin. The SSO settings page stays on
  `manage_options` — it is agency configuration, not a customer surface.

## [1.12.0] - 2026-07-21

### Added

- IdP auto-provisioning: Min side users without an existing WordPress account
  can now be created automatically as `simpel_admin`, behind
  `MINSIDE_IDP_AUTOPROVISION`. Every provisioning event writes an audit row
  (email, WordPress user ID, role claim, JWT ID, timestamp) to
  `wp_nettsmed_idp_provision_audit`. (TSK-19399)

### Changed

- Min side IdP login now requires the assertion's `role` claim to be `owner`
  or `member` — logins are rejected fail-closed for any other value,
  including a missing claim. (TSK-19399)

## [1.11.2] - 2026-07-07

### Fixed

- Redirect failed browser-based Min side login attempts back to WordPress login
  with a generic error message instead of showing raw REST JSON.

## [1.11.1] - 2026-07-07

### Fixed

- Avoid PHP warnings when a site defines `NETTSMED_HELP_BASE` before the
  generated contracts file is loaded.

## [1.11.0] - 2026-07-07

### Added

- Min side as IdP for WordPress login, behind `MINSIDE_IDP_ENABLED`. Adds a
  visible "Logg inn med Min side" button on `wp-login.php` when enabled and a
  signed `nettsmed/v1/idp/login` REST endpoint that accepts short-lived EdDSA
  assertions from Min side. The endpoint maps only existing WordPress users by
  e-mail, rejects users with `manage_options`, never provisions users, and keeps
  classic WordPress login as fallback. The public key can be set per site with
  `MINSIDE_IDP_PUBLIC_KEY`. (TSK-19194)

## [1.10.0] - 2026-07-06

### Added

- Self-serve "La Spør AI lese nettstedet" consent + a signed read route,
  replacing the app-password credential from TSK-19168 with Model B
  (see nettsmed-kundestotte's 2026-07-06 design doc). New `inc/ai-read-consent.php`:
  - A "Spør AI" page under Settings with an on/off toggle
    (`manage_options`-gated). Shows an "ikke koblet til Min side" state and
    disables the toggle when Min side-SSO isn't configured.
  - Ledd 2 — toggling mints a short-lived RS256 JWT (reusing
    `minside-sso.php`'s private-key + site_key helpers, same mint mechanics
    as `ai-tools-token.php`, no `sub` claim) and POSTs it to minside's
    `/api/ai/wp/consent` so `tenant_sites.ai_read_enabled` stays in sync. The
    local `nettsmed_ai_read_enabled` option is authoritative regardless of
    whether the ping succeeds; failures surface as an admin notice.
  - Ledd 3 — a new `nettsmed/v1/ai/{posts,pages,post-types,post}` REST
    namespace (GET only), gated on an EdDSA-signed bearer assertion from
    minside verified with `sodium_crypto_sign_verify_detached` against a new
    `NETTSMED_AI_CALLBACK_PUBKEY` contract constant (`iss`/`aud`/`exp`/`iat`/
    `site_key` checks, ~30s clock-skew grace) plus the local consent flag.
    Any verification failure returns a generic 403 — never leaks which check
    failed. Responses are curated, published-only projections built from
    native `get_posts()`/`get_post_types()`; `post?id=` status-guards against
    guessable IDs (drafts/private answer identically to a missing ID) and
    never exposes author/email/raw fields. (TSK-19168)

## [1.9.0] - 2026-07-05

### Added

- Short-lived RS256 token minting for the Nora widget chat's AI tools
  (`inc/ai-tools-token.php`), so the cross-site `hjelp.nettsmed.no` iframe can
  prove which site it's running on without any cookie crossing the boundary.
  New admin-ajax action `nettsmed_ai_token` (logged-in wp-admin users only,
  nonce-protected) mints a 120s single-use JWT (`iss`/`aud`/`site_key`/`iat`/
  `exp`/`jti`, no user identity) reusing `minside-sso.php`'s existing private
  key and site_key — same fail-closed behavior when `MINSIDE_SSO_PRIVATE_KEY`
  is absent (endpoint answers 503, drawer stays KB-only). A new postMessage
  bridge enqueued alongside the help widget answers `nettsmed-wp-token-request`
  from the drawer iframe with a freshly minted `nettsmed-wp-token`, validating
  both the message origin and that the sender is the drawer iframe itself.
  (TSK-19168)

### Fixed

- `kernl.version` and the Sentry release constant (`NettsmedSentry::VERSION`)
  had drifted from the plugin header since 1.3.x, so Kernl's version marker
  and Sentry error-event tagging were both stale for several releases. Synced
  both to 1.9.0; they now match the plugin header. (TSK-19107)

## [1.8.1] - 2026-07-01

### Changed

- SSO mint now sources its JWT contract values (`iss`, `aud`, TTL) from a
  vendored, auto-generated `inc/contracts.generated.php` instead of hardcoded
  constants. This file is the shared single source of truth with minside's
  verifier (`@nettsmed/contracts` in the `nettsmed-kundestotte` monorepo),
  eliminating cross-repo drift. Emitted token values are byte-for-byte
  identical to 1.8.0 — no runtime behavior change. Regenerate with
  `pnpm gen:php` in the monorepo and re-copy the file on any contract change.

## [1.8.0] - 2026-06-30

### Removed

- Floating launcher (the branded blue help/«Kontakt oss» bubble,
  `#minside-launcher` on `wp_footer`) from `inc/minside-sso.php`. Frontend help
  and contact are now consolidated into the Nora assistant; in wp-admin, Min
  side lives in the Nora help drawer. (TSK-19103)
- Launcher-only helper `support_email()` and the `minside_accent_color` /
  `minside_support_email` filters (now unused).

### Unchanged

- SSO mint, SP-initiated flow, sidebar springboard, admin-bar shortcut and
  `launch_url()` are untouched.

## [1.7.1] - 2026-06-26

### Changed

- Min side launch (`launch_url`) now routes through minside's SP-initiated
  `/sso/start?domain=&return=` instead of the local nonce-protected admin-post
  mint. The "Min side" button now traverses the same CSRF-state-protected flow as
  the `/login` path, so it keeps working when minside enforces `SSO_V2_ENABLED`
  (the old `state=''` admin-post mint would be rejected under V2). The admin-post
  handler is retained for backward compatibility but no longer used by the button.

## [1.7.0] - 2026-06-26

### Removed

- `fjellestad-support-backend-widget.php` — BetterDocs cross-domain chat widget
  (hardcoded nettsmed.no docs; superseded by Nora).
- `custom-dashboard.php` + `assets/css/my-custom-dashboard.css` +
  `assets/html/my-custom-dashboard-content.html` — "Brukerveiledning" wp-admin
  menu page with static HTML content (superseded by Nora).
- `add_dynamic_menu_for_users()`, `display_embed_page()`, `add_embed_page_script()`
  from `inc/admin-dashboard-settings.php` — configurable embed-code widget that
  exposed arbitrary iframe content via wp-options (superseded by Nora).
- `admin_dashboard_embed_code` and `admin_dashboard_menu_title` settings entries
  and their form fields from the Dashboard Settings page.

### Fixed

- `redirect_to_custom_dashboard()` in `simpel-admin-role.php` now redirects
  non-admin users to `index.php` instead of the removed `brukerveiledning` page.

## [1.6.0] - 2026-06-26

### Added

- Min side SSO (inc/minside-sso.php): hardened JWT minting — aud claim set to
  `minside.nettsmed.no`, exp=iat+90s, jti=bin2hex(random_bytes(16)) CSPRNG,
  state claim echoes SP-initiated state for CSRF protection.
- SP-initiated flow: `?minside_sso=start&state=X&return=/path` handler reads and
  forwards state inside the assertion; preserves state+return on WP-login bounce.
- emit_sso_post: Cache-Control no-store/no-cache/private + nocache_headers() +
  DONOTCACHEPAGE — prevents page caches from serving the SSO form.
- Fail-closed key loading: MINSIDE_SSO_PRIVATE_KEY must be defined as a
  wp-config.php constant; no wp_option fallback. If absent, admin-notice is shown
  and Sentry is notified on attempted mint.
- MINSIDE_SSO_AUTOBOUNCE constant defaulting to false (auto-bounce disabled).

### Removed

- Private key wp_option fallback (minside_sso_private_key option) — constant-only
  going forward. Existing option values in the DB are ignored and can be deleted.
- Settings-page private key textarea — replaced by constant-status indicator.

## [1.5.0]

### Added

- Min side integration in the Nora drawer. When the minside-SSO bridge plugin is
  present and configured, the drawer shows a «Min side»-section in its top bar
  (Åpne Min side + Trafikk & drift / Fakturaer / Support-saker + Kontakt oss).
  Clicking a link postMessages this parent page, which opens the matching
  minside-SSO launch URL (token minted server-side; origin-validated against the
  hjelp.nettsmed.no iframe). This replaces the separate floating «Åpne Min side»
  launcher so wp-admin has a single widget — Nora.

## [1.4.0]

### Added

- Nora — context-aware AI help drawer in wp-admin. Enqueues the shared Nettsmed
  chat widget from hjelp.nettsmed.no across admin pages, passing the current
  screen id and detected stack (WooCommerce / Elementor / Gutenberg / WordPress)
  so the drawer surfaces screen-aware suggestions and weights its answers. Help
  content is public, so no auth/token crosses the iframe. New `inc/ai-help-drawer.php`;
  help center base overridable via the `NETTSMED_HELP_BASE` constant.

## [1.3.1]

### Fixed

- Include vendor/ in repository so Kernl-distributed zip contains Composer dependencies

## [1.3.0]

### Added

- Sentry error reporting integration for plugin-scoped error monitoring

### Changed

- Hardcode Sentry DSN in plugin — no longer requires wp-config.php constant

## [1.2.5]

### Changed

- Extended 2FA bypass to include Editor, Author and Contributor roles

## [1.2.4]

### Fixed

- Analytics menu field no longer accessible when Plausible plugin is inactive

## [1.2.3]

### Fixed

- Editors now have view access to Analytics (Plausible)

## [1.2.2]

### Added

- Plausible analytics as "Analyse" page

## [1.2.1]

### Added

- Security toggle for disabling 2FA for simple admins

## [1.2.0]

### Added

- Embed help doc for site-specific helpdesk documentation
- Nettsmed Admin dashboard in WordPress backend

## [1.1.8]

### Changed

- Hide additional backend pages for simple admin role

## [1.1.7]

### Changed

- Optimized backend widget
- White label edits for Nettsmed
