### Fixed (go): the MySQL artifact store reads the row to settle a duplicate index record

On an index-record insert, error 1062 was taken as "already indexed" when its message held `capsule_store_index_records_id` anywhere: in the name of another key, or in the duplicated value. The store now reads the row instead of the message: the same row is already indexed, a different one under the same capsule is an error, and with no row the duplicate is returned. ([#1414](https://github.com/action-state-group/capsule-evidence/issues/1414))
