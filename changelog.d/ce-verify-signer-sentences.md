### Fixed (capsulectl): `verify --profile` names an untrusted signer and a record beside an unusable checkpoint

A record signed by a producer the profile does not trust printed "Changed" words. The line now says the signer is not trusted, and whether the record matched the log's store or nothing shows it was changed. An unusable checkpoint beside a record that does not match the store now says both.
