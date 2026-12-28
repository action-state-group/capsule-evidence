# Books written by older releases

Each folder is one book, written by the `capsule-evidence/go` release it is named after with [make/main.go](make/main.go): two records, a checkpoint after each, and the bundle of the second. The keys are test keys written in that program; they sign nothing else.

| Folder | Its log library | Checkpoint claims |
|---|---|---|
| `v0.8.0` | `checkpointed-local-log/go` v0.6.0 | the earlier form of draft -01 |
| `v0.11.0` | v0.10.0 | the earlier form of draft -01 |
| `v0.14.0` | v0.13.0 | the current form |
| `v0.15.0` | v0.13.0 | the current form |

`earlier_form_books_test.go` opens a copy of each. They are never regenerated with a newer release: that would remove what they test. To add a release, in an empty folder with a copy of `main.go`:

```bash
go mod init example.com/make
go get github.com/action-state-group/capsule-evidence/go/store@v0.15.0
go mod tidy
go run . /path/to/testdata/earlier-form/v0.15.0
```
