### Added (capsulectl): `store init --record-key ml-dsa-65|ed25519` hands the record key choice to the plugin that keeps the log

A plugin backend that implements the new optional `RecordKeyInitializer` receives the name through `InitWithRecordKey`; without the flag `Init` runs as before. A backend that lacks the interface, a profile whose log the core keeps, and a value outside the two names are each refused before anything is created, so a requested key is never dropped silently. The default key is unchanged. ([#1028](https://github.com/action-state-group/capsule-evidence/issues/1028))
