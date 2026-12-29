# Share one action

Your log is for you. The record is the part another party can check without seeing your log, so it leaves out your own details, such as an order number or a customer's name, on purpose.

Operation names and agent IDs stay readable to anyone who holds the record, so keep customer names out of them.

Place `guide/` beside your app. From the folder that holds your app’s folder:

```sh
curl -fsSL https://github.com/action-state-group/capsule-evidence/archive/c839985587af406217c956edfa01f6b37307c218.tar.gz | tar -xz --strip-components=3 capsule-evidence-c839985587af406217c956edfa01f6b37307c218/examples/share-one-action/guide
```

Leave [starter](one-action.zip) zipped.

Follow the steps **by hand**, or give your **coding agent** this:

> Follow these steps through my app’s sign-in and show both replies before publication.

## 1 · Connect

Open a shell in your app’s root folder, with your app’s Python environment activated.

```sh
python -m pip install --upgrade --only-binary=:all: 'capsule-evidence>=0.31.0'
```

```sh
. ../guide/start.sh
```

[Setup](start.sh) checks the starter and unpacks it outside Git. Setup prints the path of a private folder. Keep it.

If your app has no sign-in of its own, such as a queue or a script that was given no token, set `account = None` in the lines you paste, skip signing in at step 3 and skip step 6. Do not make a user or a token for this.

If your app is a server, run `python -m action_setup service`. Make the edits it prints, restart the server in the background from this shell, then go to **step 2**.

Commands and chats: print the edit, then paste it into your app. It changes no file.

```sh
python -m action_setup
```

In the pasted lines, check that the signed-in account is passed before the action runs, and that the agent ID and your own reference for the action are passed after it succeeds. Do not pass tokens or private text.

To name the organisation accountable for the app, write the line as `note(agent_id, "operation", ref, operator=name)`, where `name` comes from your app's own configuration. The name goes into the record, and so to whoever receives it. Without it the record names no operator. `python -m one_action check` then says `operator: not given`.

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

**Command or chat** · Start your test from the setup shell too. A command or chat records only there, or in a shell where both `ONE_ACTION_HOME` and `PYTHONPATH` are set as [start.sh](start.sh) sets them. Started any other way, it records nothing and does not say so.

## 3 · Record and check

Sign in to your app and try two safe actions. Check the replies. Check that the agent ID, the reference and any trace ID printed with **Recorded** match your own log. Then send no more test actions until you have run the commands below, and in a chat type `quit`: they take the latest record.

Your app keeps its own sign-in and agent IDs. The record sits beside your logs and traces and replaces nothing of yours. Once you have shared it or had it witnessed, it cannot be rewritten without that showing.

```sh
python -m one_action prepare && python -m one_action check
```

The last line is `VALID`. One row says `NOT SHOWN`: no witness receipt is included yet. The signature row shows `–` where the viewer says `pass`: the signature checks, but a key does not say whose it is.

Later server records stay local and unwitnessed in `later/` by default. To export the latest, stop the server, copy `later/` to a new private `snapshot/` beside it and run `ONE_ACTION_HOME="$ONE_ACTION_HOME/snapshot" python -m one_action prepare` in the setup shell.

A command or chat stops recording once you run `prepare`, and does not say so.

## 4 · Edit copy

```sh
python -m one_action edit && python -m one_action check-edit
```

The check says **INVALID** and exits with 1. The line `Changed field: records[0].developer` names what was edited. Four checks fail together: the record’s ID, its signature, what it cites and its place in the log.

## 5 · Viewer

[Verify a capsule](https://agentactioncapsule.org/docs/verify-a-capsule) · Select `ledger.signing_key.pub.pem` under **producer's public key**. Without that key the page says **Incomplete**. Never give it a private key.

For `original.json` the page says **Verified**, which is VALID on the command line.

For `edited.json` it says **Failed**, which is INVALID.

## 6 · Exchange

In this kit both agents run on your computer and the answer travels as a file. In real use the other party runs its own agent on its own computer. [Two builders](PAIR.md)

**If your test pays, books or sends something, do not run it again. Use the separate way below, or the chat way if your sign-in lives only inside your running chat.**

**Only for a test that changes nothing** · Run `python -m exchange start`. When it says ANSWER ONLY, repeat the harmless test, then skip to **Finish**. In a chat, type `quit` afterwards.

**A chat that signs you in itself** · Both `return` lines you pasted first sit above your action: check that they do. While the exchange waits, a chat started from the setup shell answers without acting, and one started elsewhere under your own account says `Not run: an exchange is waiting.`

Run `python -m exchange start`. When it says ANSWER ONLY, start your chat again from that shell, sign in and repeat the tool request. The terminal must print `Answer only. Stopped before dispatch.` Type `quit`, then skip to **Finish**.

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

If your app has no current user, as with a queue or a script, use a token your app was already given and let your app’s own check read it. In this shell run `read -rs APP_TOKEN && export APP_TOKEN`, paste the token and press Enter, then use a line such as `import os; from auth import verify_token; account = verify_token(os.environ["APP_TOKEN"])`. Never make a token here.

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

Look for **Received 1** from each side. Look for `byte-identical` after each of your log files: the exchange did not change them. Check that the only changes in your app are the lines you pasted. A refusal prints as `no_such_subject` here, even for a record that exists: it does not tell the other side whether the record exists.

**INCOMPLETE** · Exit 2, with no FAIL row. The record matches its ID and its signature checks. Three things stay open: who owns the key, how the sender chose the record, and whether a witness saw the log.

## 7 · Public witness

Public and linkable at https://witness.agentactioncapsule.org

- Signed checkpoint, stable log ID (random for a new ledger), current and previous sizes and root hashes, consistency proof and timestamp.
- Signing key ID, signature, ML-DSA public key, registration time and inclusion receipt.

The contents of your actions and your private key stay on your computer. Publish only if you agree, and only once.

```sh
python -m one_action witness --publish-checkpoint
```

Keep `witnessed.json`. In the rows printed, check that `https://witness.agentactioncapsule.org` is marked `ok`. The verifier’s last line is `VALID`. To check the receipt in the [viewer](https://agentactioncapsule.org/docs/verify-a-capsule), select the public key and also give `kit/witnesses.json` from the private folder as the **Witness directory**. Without it the page checks no receipt. The witness’s time does not show that the action was correct, authorized or agreed. Then close the shell.
