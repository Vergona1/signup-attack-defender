#!/usr/bin/env python3
"""
Sign-up attack defender for Gmail.

Finds every email (from yesterday onward, then continuously) that was addressed
to a *dotted* variant of your Gmail address (e.g. jo.hn.smith@gmail.com when
your real address is johnsmith@gmail.com), then for each one:

  1. Applies the label "Signup Attack Spam"
  2. Archives it (removes it from the Inbox) and marks it read
  3. Replies to the sender asking them to remove the address from their lists
     and close the account, quoting the exact dotted address they have on file
  4. (Optional) Uses the sender's RFC 8058 one-click unsubscribe link if present

Your account address is read from the Gmail account you sign in with, so it is
never stored in this file. Mail to your real, undotted address is never touched.
"""

import argparse
import base64
import json
import logging
import re
import sys
import time
import urllib.request
from datetime import datetime, timedelta
from email.message import EmailMessage
from email.utils import getaddresses, parseaddr
from pathlib import Path

from google.auth.transport.requests import Request
from google.oauth2.credentials import Credentials
from google_auth_oauthlib.flow import InstalledAppFlow
from googleapiclient.discovery import build
from googleapiclient.errors import HttpError

# --------------------------------------------------------------------------- #
# Configuration
# --------------------------------------------------------------------------- #
LABEL_NAME = "Signup Attack Spam"
LABEL_QUERY = "signup-attack-spam"         # how Gmail search spells the label
POLL_SECONDS = 60                          # how often to check for new mail
MAX_REPLIES_PER_DAY = 400                  # consumer Gmail caps sending at ~500/day
MARK_AS_READ = True

HERE = Path(__file__).resolve().parent
CREDENTIALS_FILE = HERE / "credentials.json"   # OAuth client you download from Google Cloud
TOKEN_FILE = HERE / "token.json"               # created on first login
STATE_FILE = HERE / "state.json"               # remembers who has been replied to
TEMPLATE_FILE = HERE / "reply_template.txt"    # your custom reply text
LOG_FILE = HERE / "signup_attack.log"

SCOPES = ["https://www.googleapis.com/auth/gmail.modify"]  # read, label, send
GMAIL_DOMAINS = {"gmail.com", "googlemail.com"}
RECIPIENT_HEADERS = ["To", "Cc", "Delivered-To", "X-Original-To", "Envelope-To"]
NO_REPLY_PATTERN = re.compile(
    r"(no[-_.]?reply|do[-_.]?not[-_.]?reply|mailer-daemon|postmaster|bounce)",
    re.IGNORECASE,
)

DEFAULT_TEMPLATE = """\
Hello,

I am the owner of the Gmail inbox that receives mail sent to {fraud_email}.

I am currently the victim of a "sign-up bombing" attack: someone is
mass-registering my email address on hundreds of websites and mailing lists
in order to flood my inbox. I did NOT create an account with you or subscribe
to your mailing list.

Please do the following:
  1. Remove {fraud_email} from ALL of your mailing lists and marketing emails.
  2. Close and delete any account registered with {fraud_email}.
  3. Do not send any further email to this address.

Fraudulent email address used to register (for your records):
    {fraud_email}

(Gmail ignores periods in addresses, so {fraud_email} is delivered to my
inbox even though it is not an address I gave you.)

This is an automated message sent because of the volume of fraudulent
sign-ups. Thank you for your help.
"""

log = logging.getLogger("signup-defender")


# --------------------------------------------------------------------------- #
# Helpers
# --------------------------------------------------------------------------- #
def setup_logging() -> None:
    fmt = logging.Formatter("%(asctime)s  %(levelname)-7s %(message)s", "%Y-%m-%d %H:%M:%S")
    log.setLevel(logging.INFO)
    for handler in (logging.StreamHandler(sys.stdout), logging.FileHandler(LOG_FILE, encoding="utf-8")):
        handler.setFormatter(fmt)
        log.addHandler(handler)


def get_service():
    creds = None
    if TOKEN_FILE.exists():
        creds = Credentials.from_authorized_user_file(str(TOKEN_FILE), SCOPES)
    if not creds or not creds.valid:
        if creds and creds.expired and creds.refresh_token:
            creds.refresh(Request())
        else:
            if not CREDENTIALS_FILE.exists():
                sys.exit(f"Missing {CREDENTIALS_FILE.name}. Download your OAuth client JSON "
                         f"from Google Cloud Console and save it next to this script.")
            flow = InstalledAppFlow.from_client_secrets_file(str(CREDENTIALS_FILE), SCOPES)
            creds = flow.run_local_server(port=0)
        TOKEN_FILE.write_text(creds.to_json(), encoding="utf-8")
    return build("gmail", "v1", credentials=creds, cache_discovery=False)


def load_state() -> dict:
    state = {"replied": [], "checked": [], "sent_counts": {}}
    if STATE_FILE.exists():
        try:
            state.update(json.loads(STATE_FILE.read_text(encoding="utf-8")))
        except json.JSONDecodeError:
            log.warning("state.json was unreadable; starting fresh")
    return state


def save_state(state: dict) -> None:
    state["checked"] = state["checked"][-50000:]  # keep the file bounded
    tmp = STATE_FILE.with_suffix(".tmp")
    tmp.write_text(json.dumps(state, indent=1), encoding="utf-8")
    tmp.replace(STATE_FILE)


def load_template() -> str:
    if not TEMPLATE_FILE.exists():
        TEMPLATE_FILE.write_text(DEFAULT_TEMPLATE, encoding="utf-8")
        log.info("Created %s - edit it to customise your reply.", TEMPLATE_FILE.name)
    return TEMPLATE_FILE.read_text(encoding="utf-8")


def find_dotted_variant(headers: dict, base_local: str):
    """Return the dotted variant of the user's address this mail was sent to, or None."""
    values = [headers[h] for h in RECIPIENT_HEADERS if h in headers]
    for _name, addr in getaddresses(values):
        addr = addr.strip()
        if "@" not in addr:
            continue
        local, domain = addr.rsplit("@", 1)
        if domain.lower() not in GMAIL_DOMAINS:
            continue
        core = local.split("+", 1)[0]          # ignore +tags
        if "." in core and core.replace(".", "").lower() == base_local:
            return addr
    return None


def ensure_label(service) -> str:
    labels = service.users().labels().list(userId="me").execute().get("labels", [])
    for label in labels:
        if label["name"].lower() == LABEL_NAME.lower():
            return label["id"]
    body = {"name": LABEL_NAME, "labelListVisibility": "labelShow", "messageListVisibility": "show"}
    created = service.users().labels().create(userId="me", body=body).execute()
    log.info("Created label '%s'", LABEL_NAME)
    return created["id"]


def list_candidate_ids(service, after_epoch: int):
    query = f"after:{after_epoch} -in:sent -in:drafts -in:trash -label:{LABEL_QUERY}"
    page_token = None
    while True:
        resp = service.users().messages().list(
            userId="me", q=query, includeSpamTrash=True, maxResults=500, pageToken=page_token
        ).execute(num_retries=5)
        for m in resp.get("messages", []):
            yield m["id"]
        page_token = resp.get("nextPageToken")
        if not page_token:
            break


WANTED_HEADERS = RECIPIENT_HEADERS + ["From", "Reply-To", "Subject", "Message-ID", "References",
                                      "List-Unsubscribe", "List-Unsubscribe-Post", "Auto-Submitted"]


def get_metadata(service, msg_id: str) -> dict:
    msg = service.users().messages().get(
        userId="me", id=msg_id, format="metadata", metadataHeaders=WANTED_HEADERS
    ).execute(num_retries=5)
    canonical = {w.lower(): w for w in WANTED_HEADERS}
    headers = {}
    for h in msg.get("payload", {}).get("headers", []):
        name = canonical.get(h["name"].lower(), h["name"])
        # join repeated headers (e.g. multiple Delivered-To)
        headers[name] = f"{headers[name]}, {h['value']}" if name in headers else h["value"]
    return {"id": msg["id"], "threadId": msg["threadId"], "labelIds": msg.get("labelIds", []), "headers": headers}


def send_reply(service, my_email: str, meta: dict, fraud_email: str, template: str, to_addr: str) -> None:
    h = meta["headers"]
    subject = h.get("Subject", "").strip()
    if not subject.lower().startswith("re:"):
        subject = f"Re: {subject}" if subject else f"Please remove {fraud_email} - fraudulent sign-up"

    msg = EmailMessage()
    msg["To"] = to_addr
    msg["From"] = my_email
    msg["Subject"] = subject
    if h.get("Message-ID"):
        msg["In-Reply-To"] = h["Message-ID"]
        msg["References"] = f"{h.get('References', '')} {h['Message-ID']}".strip()
    msg.set_content(template.replace("{fraud_email}", fraud_email))

    raw = base64.urlsafe_b64encode(msg.as_bytes()).decode()
    service.users().messages().send(
        userId="me", body={"raw": raw, "threadId": meta["threadId"]}
    ).execute(num_retries=5)


def one_click_unsubscribe(headers: dict) -> bool:
    """RFC 8058 one-click unsubscribe. Only used when the sender explicitly supports it."""
    post = headers.get("List-Unsubscribe-Post", "")
    if "one-click" not in post.lower():
        return False
    urls = re.findall(r"<(https://[^>]+)>", headers.get("List-Unsubscribe", ""))
    if not urls:
        return False
    req = urllib.request.Request(
        urls[0], data=b"List-Unsubscribe=One-Click", method="POST",
        headers={"Content-Type": "application/x-www-form-urlencoded"},
    )
    try:
        with urllib.request.urlopen(req, timeout=15) as resp:
            return 200 <= resp.status < 400
    except Exception as exc:  # noqa: BLE001 - best effort only
        log.debug("Unsubscribe failed: %s", exc)
        return False


def is_auto_reply(headers: dict) -> bool:
    value = headers.get("Auto-Submitted", "no").strip().lower()
    return value.startswith("auto-replied")


# --------------------------------------------------------------------------- #
# Main processing
# --------------------------------------------------------------------------- #
def process_message(service, args, state, label_id, my_email, base_local, template, msg_id) -> bool:
    meta = get_metadata(service, msg_id)
    h = meta["headers"]

    if label_id in meta["labelIds"] or "TRASH" in meta["labelIds"]:
        return False
    fraud_email = find_dotted_variant(h, base_local)
    if not fraud_email:
        state["checked"].append(msg_id)        # legit mail - never look at it again
        return False

    sender = parseaddr(h.get("From", ""))[1]
    reply_to = parseaddr(h.get("Reply-To", ""))[1] or sender
    log.info("MATCH  %-38s from %-40s | %s", fraud_email, sender, h.get("Subject", "")[:60])

    if args.dry_run:
        return True

    # 1+2. Label + archive (+ mark read)
    remove = ["INBOX"] + (["UNREAD"] if MARK_AS_READ else [])
    service.users().messages().modify(
        userId="me", id=msg_id, body={"addLabelIds": [label_id], "removeLabelIds": remove}
    ).execute(num_retries=5)

    # 3. Reply (once per sender + fraudulent address)
    key = f"{reply_to.lower()}|{fraud_email.lower()}"
    today = datetime.now().strftime("%Y-%m-%d")
    sent_today = state["sent_counts"].get(today, 0)

    if args.no_reply:
        pass
    elif not reply_to or "@" not in reply_to:
        log.info("       no reply address - skipped reply")
    elif reply_to.split("@")[0].replace(".", "").lower() == base_local and \
            reply_to.split("@")[-1].lower() in GMAIL_DOMAINS:
        log.info("       sender is you - skipped reply")
    elif NO_REPLY_PATTERN.search(reply_to):
        log.info("       no-reply sender (%s) - skipped reply", reply_to)
    elif is_auto_reply(h):
        log.info("       auto-reply message - skipped reply to avoid loops")
    elif key in state["replied"]:
        log.info("       already replied to %s about %s", reply_to, fraud_email)
    elif sent_today >= MAX_REPLIES_PER_DAY:
        log.warning("       daily reply cap (%d) reached - skipped reply", MAX_REPLIES_PER_DAY)
    else:
        try:
            send_reply(service, my_email, meta, fraud_email, template, reply_to)
            state["replied"].append(key)
            state["sent_counts"] = {today: sent_today + 1}
            save_state(state)  # record immediately so a crash/restart never double-replies
            log.info("       replied to %s (saved - won't reply again)", reply_to)
        except HttpError as exc:
            log.error("       reply to %s failed: %s", reply_to, exc)

    # 4. One-click unsubscribe (works even for no-reply senders)
    if not args.no_unsubscribe and one_click_unsubscribe(h):
        log.info("       one-click unsubscribed")

    return True


def run_pass(service, args, state, label_id, my_email, base_local, template, after_epoch) -> int:
    checked = set(state["checked"])
    handled = 0
    for msg_id in list(list_candidate_ids(service, after_epoch)):
        if msg_id in checked:
            continue
        try:
            if process_message(service, args, state, label_id, my_email, base_local, template, msg_id):
                handled += 1
        except HttpError as exc:
            log.error("Error on message %s: %s", msg_id, exc)
        if handled and handled % 25 == 0:
            save_state(state)
    if not args.dry_run:
        save_state(state)
    return handled


def main() -> None:
    parser = argparse.ArgumentParser(description="Label, archive and reply to sign-up attack emails "
                                                 "sent to dotted variants of your Gmail address.")
    parser.add_argument("--dry-run", action="store_true",
                        help="Only list what would be done; change nothing and send nothing.")
    parser.add_argument("--once", action="store_true", help="Run one pass then exit (no watching).")
    parser.add_argument("--no-reply", action="store_true", help="Label/archive only; don't send replies.")
    parser.add_argument("--no-unsubscribe", action="store_true", help="Don't use one-click unsubscribe links.")
    parser.add_argument("--days-back", type=int, default=1,
                        help="How many days back to start from (default 1 = since yesterday 00:00).")
    args = parser.parse_args()

    setup_logging()
    service = get_service()
    my_email = service.users().getProfile(userId="me").execute()["emailAddress"]
    base_local = my_email.split("@")[0].replace(".", "").lower()

    label_id = ensure_label(service)
    template = load_template()
    state = load_state()

    start = (datetime.now() - timedelta(days=args.days_back)).replace(hour=0, minute=0, second=0, microsecond=0)
    after_epoch = int(start.timestamp())
    log.info("Signed in as %s | scanning mail since %s%s", my_email, start.strftime("%Y-%m-%d %H:%M"),
             "  [DRY RUN]" if args.dry_run else "")

    handled = run_pass(service, args, state, label_id, my_email, base_local, template, after_epoch)
    log.info("First pass done: %d attack emails %s.", handled,
             "found" if args.dry_run else "handled")
    if args.once or args.dry_run:
        return

    log.info("Watching for new attack emails every %ds. Press Ctrl+C to stop.", POLL_SECONDS)
    while True:
        try:
            time.sleep(POLL_SECONDS)
            n = run_pass(service, args, state, label_id, my_email, base_local, template, after_epoch)
            if n:
                log.info("Handled %d new attack emails.", n)
        except KeyboardInterrupt:
            log.info("Stopped.")
            break
        except Exception as exc:  # keep running through network blips
            log.error("Pass failed (%s); retrying next cycle.", exc)


if __name__ == "__main__":
    main()
