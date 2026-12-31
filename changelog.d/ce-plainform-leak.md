### Fixed: `cli.PlainForm` no longer keeps commands alive

The form registered for a command is now held by the command, so a process that builds many command trees, such as a plugin's test run, frees them. The exported names and what a person reads are unchanged.
