### Changed (capsulectl): hook and ATIF records no longer contain the app's session id

Hook records no longer contain the app's session id, or a value derived from it. It stays in local state.

**Records made before this version contain the app's session id in their content. If you share that content, the id goes with it.** They stay as they are and still verify.

- **Break:** the content of a `capsulectl hook` record has no `session_id` or `session_id_digest` any more. A call id or tool name that contains the session id is left out.
- `action_id` of a hook record is a random value, `hook:HOST:` and 32 hexadecimal characters. A call's planned record and its outcome now share it; before, each had its own, made in part from a digest over the session id. The outcome of a call that was open during the update has its own; `chain.parent_capsule_id` names its planned record, as before.
- **Break:** the content of a `capsulectl import atif` record has no `session_id` and no `trajectory_id`, `original_trajectory_id` or `first_trajectory_id`, since converters often name a trajectory after its session. In their place are `trajectory`, `original_trajectory` and `first_trajectory`, each the trajectory's place in the file, and `copied: true` for a copied step. An id or name that contains a session or trajectory id of the file is left out.
- `capsulectl import atif` cannot tell for certain that an action was recorded live by a hook record made from this version on. It records the action and lists it under `possible_duplicates`. Hook records made before are matched as they were.
- Which run an imported record is of is kept on the computer that imported it, as digests, in `$XDG_STATE_HOME/capsule/atif-import/PROFILE.jsonl`, so that another export of the same run still adds only what is new. Without that file, such an action is recorded again and listed under `possible_duplicates`.
- `capsulectl import atif --check` agrees with records made before and after this version. An older `capsulectl` reports the new ones as not saying what the file says.

([#1721](https://github.com/action-state-group/capsule-evidence/issues/1721), and the `action_id` of [#1720](https://github.com/action-state-group/capsule-evidence/issues/1720))
