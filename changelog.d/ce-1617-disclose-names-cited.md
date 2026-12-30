### Changed (capsulectl): `disclose` and `permalink` name the other records whose contents they open

Both open the contents of the records the one asked for cites, two steps deep by default, and said nothing about it. They now name each such record on stderr, and `disclose --out` also lists them in `also_opened` in its JSON answer. The help of both commands and the skill's reference say so. What the bundle holds and the default depth are unchanged. ([#1617](https://github.com/action-state-group/capsule-evidence/issues/1617))
