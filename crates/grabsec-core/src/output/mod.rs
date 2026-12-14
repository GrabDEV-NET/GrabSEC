//! Report renderers: human readable console text and JSON.

mod console;

pub use console::render_console;

use crate::report::Report;

/// Pretty-printed JSON. The schema is documented in `docs/REPORT_SCHEMA.md`.
pub fn render_json(report: &Report) -> String {
    serde_json::to_string_pretty(report).expect("report is always serialisable")
}
