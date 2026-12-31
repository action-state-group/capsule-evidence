### Changed, breaking (capsulectl): `verify --bundle` answers for the whole file; a part no one checked is no longer a pass ([actionstate#4118](https://github.com/action-state-group/actionstate/issues/4118))

Before: a file with parts `capsulectl` does not read, such as a deal file, printed `"verdict":"VALID"` and exited 0, and only listed those parts as `uninterpreted`. After:

- With the `capsulectl-deal` plugin installed, a deal file is handed to `deal verify --bundle`. When the plugin reports every part checked, the result is a pass, exit 0; its failure is the command's.
- A part no one checked gives `"verdict":"INCOMPLETE"`, the line "Checked in part: ... not checked." and **exit 11**. That is the case without the plugin, with a plugin from before actionstate 0.54.0 (the line says to update it), and for an extension no plugin reads.
- Keys a file declares (`producer-key/v1`, `record-keys/v1`) and carried contents (`*/payloads`) that match their digest and are named by a record count as checked, so an ordinary bundle still exits 0. Carried contents that do not match are "not checked".

- **Not only deal files.** A bundle with a part nothing checks now exits 11 too: a contract report (`contract-report/v1`: nothing recomputes its figures) and a subject statement of a kind `capsulectl` does not evaluate (`*/subject`), or whose bundle it cannot verify on its own. A program that calls `verify --bundle` should read `verdict` (`INCOMPLETE`) and `not_read` (the kinds), not the exit code alone.

- A subject bundle's statement that it holds every record about its subject (`evidencebook/subject`) is now checked: when it does not agree with the records the file carries, the file is `"verdict":"INVALID"` and **exits 1**, with its own line. At the holder-commitment level the records are compared with the holder's own index.

A failed check still exits 1. A plugin's own `verify` verb is unchanged.
