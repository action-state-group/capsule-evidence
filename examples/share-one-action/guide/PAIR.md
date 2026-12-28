# Two builders

> Exchange one action each way through our signed-in apps and check both replies.

Replace [step 6](START.md) together. Use an authenticated channel with your authorized partner. Before you start, agree to share record IDs, action metadata, digests, signatures and the proof of membership in the log.

In the folder `$ONE_ACTION_HOME`, send the files in `out/` to your partner, and put the files you receive into `in/`. Never send private keys.

```sh
python -m exchange offer
```

Send `offer.json` and `producer.pub.pem`. Confirm both public keys with your partner by another route.

```sh
python -m exchange ask
```

Send `requests.json`. When you receive your partner’s, run `python -m exchange answer`. The first time, it stops and names a line to fill in: follow [step 6](START.md) and run it again. When it prints **204**, send `answers.json`.

```sh
python -m exchange check
```

Each of you sees **Received 1** and a signed refusal. Then return to step 7.
