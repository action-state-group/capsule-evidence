### Changed (go store, python store): a witness receipt position is an unsigned integer

Breaking. A receipt's `leaf_index` or `tree_size` written as a text is refused: the Go
store no longer puts one in a bundle, and neither store counts such a receipt in a bundle or a window chain,
as draft-mih-scitt-checkpointed-local-log-07 types the positions
(action-state-group/agent-action-capsule#1272). A bundle or window chain that already
carries one fails verification under a witness directory, a window chain is no longer made with one, and a stored
cadence receipt with one reads as corrupt. In a bundle or a window chain the Go store reads
a receipt's members by their exact names, so `LEAF_INDEX` no longer stands for `leaf_index`.
