### Fixed: `GetCapsule` refuses a padding record

`cli.GetCapsule` and `cli.GetCapsuleWithKeys` returned whatever the artifact store held under an id, including a padding record, which is not a Capsule. They now return an error for one.

### Fixed: a bundle over a log with a padding record verifies

`cli.AssembleBundle` over a log that held a stored padding record failed with `record_identity_invalid`. The bundle now carries such a leaf in `completeness_certificate.non_record_leaves`. A bundle over a log without one is unchanged.
