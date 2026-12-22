### Removed (go store, python store, rust store): the `history_card/1` and `standard_history/1` staple builders; a book staples only `history_card/2` ([actionstate#692](https://github.com/action-state-group/actionstate/issues/692))

Offer staples carry `history_card/2` only. Nothing changes for reading or answering: the staple checkers still pass the `history_card/1`, `standard_history/1` and `/3` staples already issued, and a book still answers an evidence request for `history_card/1` and `standard_history/1`. This is a breaking change for a host that still builds a /1 staple.

- Go store: `Book.Staple` accepts only `history_card/2`; any other derivation is `ErrInvalid`. Removed `Cadence.HistoryCard` (use `Cadence.HistoryCard2`) and `Book.StapleForDeal`: only a `standard_history/1` staple recorded a deal, so it had nothing left to do. `Book.StandardCardDeals` stays and reads the deals already recorded; nothing records a new one.
- Python store: `staple` accepts only `history_card/2`. Removed `Cadence.history_card`.
- Rust store: removed `staple::staple_history_card`, `staple::staple_standard_history` and the shelf's `Cadence::history_card`; `staple::staple_history_card_2` stays.
