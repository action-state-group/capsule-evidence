### Fixed (capsulectl): the "Next:" lines at a terminal name a step you can take, as you would type it

- `profile update` names no next step. It named `store init`, also for a profile whose store was made already. (#1685)
- `store init` names no next step. It named `publish`, which needs a request file you may not have. (#1686)
- A "Next:" line, and the lines `profile create --interactive` prints to paste, name the program as you ran it, such as `./capsulectl`. They named `capsulectl`, which the shell doesn't find when it is not on your `PATH`. (#1686)

JSON output does not change.
