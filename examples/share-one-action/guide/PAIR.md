# Two builders

> Exchange one action each way through our signed-in apps and check both replies.

Replace [step 6](START.md) together. Use an authenticated channel with your authorized partner. Approve sharing IDs, action metadata, digests, signatures and membership first.

In `$ONE_ACTION_HOME` send from `out/`, receive into `in/`. Never send private keys.

```sh
python -m exchange offer
```

Send `offer.json` and `producer.pub.pem`. Independently confirm both public keys.

```sh
python -m exchange ask
```

Send `requests.json`. On receipt run `python -m exchange answer`. Send `answers.json`.

```sh
python -m exchange check
```

Both see **Received 1** and a signed refusal. Return to step 7.
