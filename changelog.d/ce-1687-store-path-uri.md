### Fixed (go/store): a store in a folder with `#`, `?` or `%` in its path

The first migration of a shelf failed with `no such table: shelf_meta` when the path held a `#`, and `OpenSQLiteIndex` opened or created another file than the one named. Both now escape the path. ([#1687](https://github.com/action-state-group/capsule-evidence/issues/1687))
