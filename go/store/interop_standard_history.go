// SPDX-License-Identifier: Apache-2.0

package store

// DerivationStandardHistory is the registered token standard_history/1
// (agent-action-capsule spec/standard-history-v0.md, cited as SH): a card,
// as of one anchor, that counts the holder's deals in the window its policy
// sets. It is recipient-free: every requester answered gets the same bytes.
// The store routes the token; the host registers the function that derives
// the card (Config.CardDerivations).
const DerivationStandardHistory = "standard_history/1"

// DerivationStandardHistory3 is the registered token standard_history/3
// (SH §11): a card counted from a shelf's book facts as of a shelf
// checkpoint. A Book serves no /3 card, since it holds no shelf facts; the
// host counts it, and a staple carries it over full_history (CheckStaple).
const DerivationStandardHistory3 = "standard_history/3"
