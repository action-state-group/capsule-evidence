### Changed (capsulectl): the library is capsule-evidence/go v0.21.0

`capsulectl` took v0.19.0 before. What a user sees:

- **Break:** `capsulectl seal`, `emit` and `publish` refuse a request with verdict `errored` and no effect. The message says which effect to write.
- **Break:** `capsulectl store init` refuses a SQLite or MySQL store that lost some of its artifact tables, and names them. It made them again, empty, before. Restore the store from a backup. A store that has only the two record tables is still upgraded: that is the layout from before the index tables, and no row changes.
- `capsulectl` does not report a retained original as verified when its capsule marks it as a salted pair and it is not one, or carries a mark this version does not know.
- `capsulectl request --response` records a signed refusal whose unsigned `detail` is not text as the refusal it is, prints it without the detail, and says so on stderr. The reply was refused as unreadable before.
