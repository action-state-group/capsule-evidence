### Added (Go, Rust): a disclosure pack may list standard_history/6

A `disclosure-pack/0` member may list `standard_history/6` in the identified and counterparty tiers, alone or beside `standard_history/5`. Either one turns the holder's Standard History switch on when the member is read back; a policy check compares the exact token, and the store's own member still lists only `/5`, so no policy digest changes. An older store (Go or Rust) refuses a member that lists `/6`, naming the token ([#930](https://github.com/action-state-group/capsule-evidence/issues/930))
