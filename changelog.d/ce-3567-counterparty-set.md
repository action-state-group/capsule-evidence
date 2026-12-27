### Added (Go): a set of stores, one per counterparty

`CounterpartySet` keeps one shelf per counterparty under one directory, each opened under its own derived keys and operator name, and runs through them one by one (actionstate#3567). No record format changes.
