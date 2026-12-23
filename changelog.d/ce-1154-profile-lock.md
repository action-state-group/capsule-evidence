### Fixed (capsulectl): two runs changing a profile no longer lose a change

`profile update` and `profile retire` now take one lock over the profiles directory, so a change made by another run at the same time, a removed trusted key included, is not written over. A run that waits more than 5 seconds for it is refused. `profile update --interactive` does not hold it while it asks: it refuses to save if the profile changed meanwhile. Plugins that change a profile take the same lock (`cli.LockProfiles`). ([#1154](https://github.com/action-state-group/capsule-evidence/issues/1154))
