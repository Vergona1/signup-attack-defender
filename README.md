# Signup Attack Defender

A small Python service that defends a Gmail inbox against a **sign-up attack** (also called subscription bombing or email bombing): someone mass-registers your address on hundreds of websites and mailing lists to flood your inbox, often to bury a real alert such as a password reset or a fraud notice.

Attackers commonly register *dotted* variants of the address (`jo.hn.smith@gmail.com` for `johnsmith@gmail.com`), because Gmail ignores periods and delivers them all to the same inbox. That gives a reliable signal: mail addressed to a dotted variant you never use is attack mail.

It was built during a real attack, where it sent more than 730 removal requests.

## What it does

For every message addressed to a dotted variant of the signed-in Gmail address, it:

1. Applies the label `Signup Attack Spam`.
2. Archives the message and marks it read.
3. Replies once to the sender, asking them to remove the address and close the account, and quoting the exact dotted address they have on file.
4. Uses the sender's one-click unsubscribe link ([RFC 8058](https://www.rfc-editor.org/rfc/rfc8058)) when the sender advertises one.

Mail sent to your real, undotted address is never touched. The address itself is read from the signed-in account and is not stored in the code.

The service makes one pass over recent mail (since yesterday by default), then checks for new mail every 60 seconds.

## Safeguards

- **Reply cap:** at most 400 replies per day (`MAX_REPLIES_PER_DAY`), under Gmail's limit of roughly 500 a day for consumer accounts.
- **One reply per sender and address:** recorded in `state.json` as soon as it is sent, so a crash or restart never double-replies.
- **Loop protection:** no reply to `no-reply`, `mailer-daemon`, `postmaster` or bounce addresses, to messages marked `Auto-Submitted: auto-replied`, or to yourself.
- **Dry run:** `--dry-run` lists what would be done and changes nothing.
- **Audit log:** every match and action is written to `signup_attack.log`.

## Setup

Requires Python 3.8 or newer and a Google account.

1. In the [Google Cloud Console](https://console.cloud.google.com/), create a project, enable the **Gmail API**, and create an **OAuth client ID** of type *Desktop app*. Add your own account as a test user on the OAuth consent screen. Download the client's JSON file and save it next to the script as `credentials.json`.
2. Install the dependencies:

   ```bash
   python3 -m venv venv
   venv/bin/pip install -r requirements.txt
   ```

   On Windows, use `venv\Scripts\pip` and `venv\Scripts\python` instead.
3. Do a dry run. The first run opens a browser to sign in and creates `token.json`:

   ```bash
   venv/bin/python signup_attack_defender.py --dry-run
   ```
4. Run it for real:

   ```bash
   venv/bin/python signup_attack_defender.py
   ```

Google may expire sign-ins for OAuth apps left in *Testing* status. If the service starts failing to authenticate, delete `token.json` and sign in again.

### Options

| Flag | Effect |
|---|---|
| `--dry-run` | List what would be done; change nothing and send nothing. |
| `--once` | Run one pass, then exit. |
| `--no-reply` | Label and archive only; send no replies. |
| `--no-unsubscribe` | Do not use one-click unsubscribe links. |
| `--days-back N` | How many days back to start from (default 1: since yesterday 00:00). |

The reply text lives in `reply_template.txt`; `{fraud_email}` is replaced with the dotted address each sender used. The label name, polling interval and daily cap are constants at the top of the script.

## Run as a service (Linux)

`signup-defender.service` is a systemd unit that expects the project in `/opt/signup-defender` with a virtual environment in `venv/`.

1. Copy the project, `credentials.json` and `token.json` to `/opt/signup-defender` on the server. Signing in needs a browser, so create `token.json` on a desktop first.
2. Create the virtual environment there and install the requirements.
3. Set `User=` in the unit file to the Linux user that owns the folder, then:

   ```bash
   sudo cp signup-defender.service /etc/systemd/system/
   sudo systemctl daemon-reload
   sudo systemctl enable --now signup-defender
   journalctl -u signup-defender -f
   ```

## Files

| File | Purpose | In the repository? |
|---|---|---|
| `signup_attack_defender.py` | The service | Yes |
| `reply_template.txt` | Reply text | Yes |
| `requirements.txt` | Python dependencies | Yes |
| `signup-defender.service` | systemd unit | Yes |
| `credentials.json` | OAuth client secret from Google Cloud | **Never** |
| `token.json` | Grants access to the mailbox | **Never** |
| `state.json` | Senders already answered (holds email addresses) | **Never** |
| `signup_attack.log` | Audit log (holds email addresses) | **Never** |

The four private files are listed in `.gitignore`.

## Security notes

- The service requests the `gmail.modify` scope, which it needs to read headers, label, archive and send. Anyone holding `token.json` has that access to the mailbox, so keep it readable only by the service user (`chmod 600`) and off shared machines.
- Only message headers are read, never message bodies.
- One-click unsubscribe sends a single HTTPS POST to a URL supplied by the sender, and only when the message carries a `List-Unsubscribe-Post` header that declares one-click support. Use `--no-unsubscribe` if you do not want the service contacting sender-supplied URLs.
- Replying confirms to the sender that the address is live. That is the intent here, because the senders are legitimate sites that were handed the address by an attacker. Use `--no-reply` if it does not suit your case.
