//! React SRE web dashboard (`GET /dashboard`, `GET /dashboard/app.js`) served directly by
//! `nginora-admin` with zero external origins and strict `script-src 'self'` CSP isolation.
//!
//! The UI source lives in `crates/nginora-admin/dashboard-ui/` (React + Vite). Running
//! `pnpm install && pnpm run build` there regenerates the two embedded assets below, so a
//! plain `cargo build` never needs Node.js.

/// Pre-rendered HTML document (markup + inlined CSS) served at `GET /dashboard`.
pub const DASHBOARD_HTML: &str = include_str!("../assets/dashboard/index.html");

/// Single-file React bundle served at `GET /dashboard/app.js`; hydrates [`DASHBOARD_HTML`].
pub const DASHBOARD_APP_JS: &str = include_str!("../assets/dashboard/app.js");
