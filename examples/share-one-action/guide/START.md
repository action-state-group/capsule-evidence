# Share one action

Your log is for you. The record is the part another party can check without seeing your log, so it leaves out your own details, such as an order number or a customer's name, on purpose.

Operation names and agent IDs stay readable to anyone who holds the record, so keep customer names out of them.

Place `guide/` beside your app. Leave [starter](one-action.zip) zipped.

**By hand** ↓ **Coding agent**

> Follow these steps through my app’s sign-in and show both replies before publication.

## 1 · Connect

App root, activated shell.

```sh
python -m pip install --upgrade --only-binary=:all: 'capsule-evidence>=0.27.0'
```

```sh
. ../guide/start.sh
```

[Setup](start.sh) checks the starter and unpacks it outside Git. Setup prints the path of a private folder. Keep it.

Servers: `python -m action_setup service`. Follow its edits, restart the server in the background from this shell, then skip to **step 2**.

Commands and chats: print the edit, then paste it into your app. It changes no file.

```sh
python -m action_setup
```

Check signed-in account before dispatch, agent ID/reference after success. Exclude tokens/private text.

## 2 · Ready check

Run your test only after this says READY.

Run from your app’s folder in the setup shell. The check carries out no action in your app.

**Server** · Stop every other server of this app first. Start the server as a single process. If you use Gunicorn with a Uvicorn worker, start the same app directly with Uvicorn for this first test. Leave out `--workers` and `--reload` when starting Uvicorn.

If a record cannot be made, your action still goes through and the app says so at that action.

The address is required. Replace the example with the local address your test calls, including the port.

```sh
python ../guide/ready.py http://127.0.0.1:8000
```

Look for `READY for http://127.0.0.1:8000` with your address. Send your test to the address it names.

After this first test, start your server your usual way with the same Python environment. Keep the private starter folder in place. The edit loads the recorder from that folder, even in a new shell.

The check uses `lsof` without connecting. Every process listening at that address must have loaded the edit and have recording on.

**Command or chat that starts fresh** · Look for `READY (file only, no server checked)`.

```sh
python ../guide/ready.py
```

Anything other than READY means not ready: do not run your test. This includes an error from the command itself. Fix the named problem and run the check again.

## 3 · Record and check

Sign in. Try two safe actions. Check replies. Match **Recorded** with logged agent ID, reference and available trace ID. Then send no more test actions until you have run the commands below, and in a chat type `quit`: they take the latest record.

Your logs are unchanged. The record is an addition: once you have shared it or had it witnessed, it cannot be rewritten without that showing.

```sh
python -m one_action prepare && python -m one_action check
```

`VALID. Not independently verified: coverage, place in the log.`

**EARLIER FORM** · Signed checkpoint, no witness yet.

Later server records stay local and unwitnessed in `later/` by default. To export the latest, stop the server, copy `later/` to a new private `snapshot/` beside it and run `ONE_ACTION_HOME="$ONE_ACTION_HOME/snapshot" python -m one_action prepare` in the setup shell.

## 4 · Edit copy

```sh
python -m one_action edit && python -m one_action check-edit
```

**INVALID** (exit 1). `Changed field: records[0].developer` names the edit. Identity, signature, citations and membership fail together.

## 5 · Viewer

[Verify a capsule](https://agentactioncapsule.org/docs/verify-a-capsule) · Select `ledger.signing_key.pub.pem` under **producer's public key**. Without it: **Incomplete**. Never supply private keys.

`original.json` → **Valid** (VALID)

`edited.json` → **Failed** (INVALID)

## 6 · Exchange

In this kit both agents run on your computer and the answer travels as a file. In real use the other party runs its own agent on its own computer. [Two builders](PAIR.md)

**If your test pays, books or sends something, do not run it again. Use the separate way below.**

**Only for a test that changes nothing** · Run `python -m exchange start`. When it says ANSWER ONLY, repeat the harmless test, then skip to **Finish**. In a chat, type `quit` afterwards.

**Separate way**

If your app is a server, always use this. The 'do not run it again' warning applies only to your test. Run both commands below. Neither repeats your action.

In your app's folder, in the shell where you ran `. ../guide/start.sh`, start the exchange once.

```sh
python -m exchange start
```

When `exchange start` prints **ANSWER ONLY**, answer through your app’s sign-in without repeating the action. Stay in your app’s folder in the setup shell.

```sh
python -m exchange answer
```

**204** means answered. **Anything else means not answered: do not run your test in its place.** This includes `No module named exchange`.

The first time, it names a file and a line. Replace that line with your app’s lookup for the signed-in user, for example `import identity; account = identity.current_user()`.

Do not type a name here: a typed name signs in as that name, not as you.

Rerun only `python -m exchange answer`.

**Finish**

Before you finish, check what you have seen:

- `exchange start` printed **Inspector PID** and a number: the other side runs as its own process.
- Your app or `exchange answer` printed `Signed-in account matches recording account: yes`.
- The ID after **answered** is the record you offered.
- The ID after **refused** is the second ID asked for. If you recorded only one action, it is a random ID.

```sh
python -m exchange finish
```

Look for **Received 1** from each side. Look for `byte-identical` after each of your log files: the exchange did not change them. Check that the only changes in your app are the lines you pasted. A refusal does not tell the other side whether the record exists.

**INCOMPLETE** · Exit 2, with no FAIL row. The record matches its ID and its signature checks. Three things stay open: who owns the key, how the sender chose the record, and whether a witness saw the log. The checkpoint and the record’s place in the log are in an earlier form, so they are not independently verified.

## 7 · Public witness

Public and linkable at https://witness.agentactioncapsule.org

- Signed checkpoint, stable log ID (path hash), current and previous sizes and root hashes, consistency proof and timestamp.
- Signing key ID, signature, ML-DSA public key, registration time and inclusion receipt.

Action contents/private key stay local. Publish once only if you agree.

```sh
python -m one_action witness --publish-checkpoint
```

Keep `witnessed.json`. Match IDs and passing `witnesses.receipts`. Checkpoint timing cannot establish correctness, authorization or agreement. Close shell.
