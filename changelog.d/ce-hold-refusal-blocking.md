### Changed: refused holds mark the failed check as blocking

- A refused hold reserve or call records its failed constraint with `blocking: true`. Records written before have no `blocking` member and read as they did.
