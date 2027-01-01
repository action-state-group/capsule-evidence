### Changed (go/store, python-store): the stores compare the checkpoint's `log_id` with the log's own in every case

Reading a Bundle refuses one whose checkpoint states a `log_id` other than the certificate's, also when the checkpoint is unsigned or no given key covers it. The refusal is the one a signed checkpoint already gave. A checkpoint that states no `log_id` is read as before. The Rust store on `main` does the same; no release of the crate has it yet.
