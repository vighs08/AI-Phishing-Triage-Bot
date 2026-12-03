"""InboxVerdict command line: python triage.py samples/01_credential_phish.eml --report out/"""

import sys

from inboxverdict.cli import main

if __name__ == "__main__":
    sys.exit(main())
