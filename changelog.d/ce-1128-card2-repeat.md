### Changed (Go): a history_card/2 that lists one checkpoint twice is refused

`CheckHistoryCard2` and the Go readers that use it report `checkpoint_not_successor` for a signed checkpoint listed twice anywhere in the history, or an equal-size entry that does not follow the one before it, as agent-action-capsule d876d296749972f776cef42d2cc18812fd171521 states check 4. ([#1128](https://github.com/action-state-group/capsule-evidence/issues/1128))
