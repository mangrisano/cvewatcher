"""``python -m cvewatcher.mailworker``: deliver queued emails, when SMTP is set.

Runs ``hinoki mail worker`` with an idle poll of 2 seconds instead of Hinoki's
0.25: emails here are account notices and digests, so a short delay is fine and
an empty queue costs the database 8 times fewer queries.

Without SMTP the app queues nothing, and ``hinoki mail worker`` would exit with
"Mailer was not provided"; this exits cleanly instead, so the mail worker can
always be started alongside the app.

    python -m cvewatcher.mailworker                      # = hinoki mail worker
    python -m cvewatcher.mailworker --poll-interval 5    # its options pass through
"""

import sys

from hinoki.__main__ import main

from cvewatcher.config import get_settings

POLL_INTERVAL = "2"


def run(argv: list[str]) -> int:
    if not get_settings().smtp_configured:
        print(
            "SMTP is not configured (NOTIFY_EMAIL_HOST and NOTIFY_EMAIL_FROM): no emails to deliver"
        )
        return 0
    # The options given last win, so argv overrides the default poll interval.
    return main(["mail", "worker", "--poll-interval", POLL_INTERVAL, *argv])


if __name__ == "__main__":
    sys.exit(run(sys.argv[1:]))
