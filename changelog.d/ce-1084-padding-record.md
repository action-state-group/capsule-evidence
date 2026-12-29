### Fixed: `GetCapsule` refuses a padding record

`cli.GetCapsule` and `cli.GetCapsuleWithKeys` returned whatever the artifact store held under an id, including a padding record, which is not a Capsule. They now return an error for one. Bundle assembly, which reads every log leaf, is unchanged.
