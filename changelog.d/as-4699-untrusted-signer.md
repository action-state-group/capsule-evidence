
### Added (go/artifact): a record refused for its signer names itself and the key

A record whose signature holds and whose signer isn't trusted is refused with an `UntrustedSignerError`, which carries the record's capsule ID, the signer's public key and the kind of that key, and still matches `ErrUntrustedSigner`; its text is unchanged. A caller can so name them without looking for the record. ([actionstate#4699](https://github.com/action-state-group/actionstate/issues/4699))
