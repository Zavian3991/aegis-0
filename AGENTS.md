# Superpower OS Workspace (`superpower-os`)

## Layout & Ownership
- `docs/aegis-0-spec.md`: Active architecture spec (mirrored to `AI-Bridge/02-active-specs/`).
- `docs/cards/`: Decomposed hero cards and verified research notes.
- `crates/aegis-core/`: Standalone `#![no_std]` Rust kernel prototype. Keep zero external crate dependencies until a specific module requires them.

## Google Drive Bridge (`AI-Bridge`)
- `AI-Bridge/01-research-drops/`: Read new dated `.md` cards dropped from Gemini; do not overwrite existing drops.
- `AI-Bridge/02-active-specs/`: `agy` owns revisions to working `.md` specs here.
- `AI-Bridge/03-skills-backup/`: Raw `.md` backup mirror of `SKILL.md` files (do not edit/save these in Google Docs UI).
- Creating `.md` via Drive MCP `create_file`: ALWAYS pass `textContent`, `contentMimeType: "text/markdown"`, and `disableConversionToGoogleType: true` so Drive does not convert uploads into Google Docs.
- Updating existing `.md`: fetch metadata first, then call `upload_file_revision` with `textContent` and `contentMimeType: "text/markdown"` (pass its returned ETag if available; never fabricate one). Do not call `update_file` expecting content edits.

## Engineering & Verification Rules
- Run `cargo test` in `crates/aegis-core/` after every code change.
- Treat claims inside dropped `01-research-drops/` notes as unverified hypotheses until checked against primary sources, benchmarks, or local tests.
- Never silently weaken a `Gate 1`–`Gate 5` failure ceiling or hard-code unverified benchmark numbers.
