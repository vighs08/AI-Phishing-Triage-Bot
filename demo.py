"""Run InboxVerdict end to end on the fictional samples: python demo.py"""

from __future__ import annotations

import argparse
import os
import sys
import webbrowser
from pathlib import Path

from inboxverdict.cli import main as triage

ROOT = Path(__file__).resolve().parent
OUTPUT = ROOT / "out" / "demo"


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--no-open", action="store_true", help="do not open a report afterwards")
    args = parser.parse_args()

    os.chdir(ROOT)
    # Reputation data is simulated. The AI verdict is real, and runs only if a key is set.
    code = triage(["samples", "--demo-intel", "--report", str(OUTPUT)])
    if code == 0:
        print(f"\nReports are in {OUTPUT}")
        print("Open the dashboard with: streamlit run app.py")
        if not args.no_open:
            webbrowser.open((OUTPUT / "01_credential_phish.html").as_uri())
    return code


if __name__ == "__main__":
    sys.exit(main())
