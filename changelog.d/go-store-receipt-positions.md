### Changed (go store, python store): a witness receipt position is an unsigned integer

Breaking. A receipt's `leaf_index` or `tree_size` written as a text is refused: the Go
store no longer puts one in a bundle, and neither store counts such a receipt in a bundle or a window chain,
as draft-mih-scitt-checkpointed-local-log-07 types the positions
(action-state-group/agent-action-capsule#1272). A bundle or window chain that already
carries one fails verification under a witness directory, a window chain is no longer made with one, and the Go store
reads a stored cadence receipt with one as corrupt. The Python store refuses to write one for a new
receipt; a row already stored is left, and copied between its tables, as it stands, and it still
reads plain digits in a stored cadence receipt as the number, since released versions wrote what
they were handed. In a bundle or a window chain the Go store reads
a receipt's members by their exact names, so `LEAF_INDEX` no longer stands for `leaf_index`.
Differences from -07 remain (https://github.com/action-state-group/capsule-evidence/issues/1717): the stores still require `leaf_index`,
`tree_size` and `entry_hash`, which -07 makes optional, and a bundle or chain with a rejected receipt
still fails, where -07 says rejecting it does not make the checkpoint or log invalid.
