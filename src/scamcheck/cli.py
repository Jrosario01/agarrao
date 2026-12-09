"""`investigate <file>`: check one saved email, text file, or screenshot."""

from __future__ import annotations

import argparse
import asyncio
import os
import sys
import tempfile
from pathlib import Path

from dotenv import load_dotenv

from .agent import MODEL, PRACTICE_MODEL, investigate
from .intake import CannotCheck, Evidence, load
from .prompts import LANGUAGE_NAMES
from .verdict import FALLBACK_REPLIES, add_credits, check_family_reply, incomplete_verdict, render_report

PROJECT_ROOT = Path(__file__).resolve().parents[2]


def save_page_screenshots(pictures: list[bytes]) -> list[str]:
    """Landing-page screenshots for the owner's report (plan, M2).

    A scam page can show the person's own email pre-filled, so they're treated as private:
    a folder only the owner can open (mkdtemp makes it that way), in /tmp, which lives in
    memory on this computer and is wiped on restart. Never logged.
    """
    if not pictures:
        return []
    folder = Path(tempfile.mkdtemp(prefix="scamcheck-pages-"))
    paths = []
    for number, picture in enumerate(pictures, 1):
        path = folder / f"page-{number}.png"
        path.write_bytes(picture)
        path.chmod(0o600)
        paths.append(str(path))
    return paths


async def check(evidence: Evidence, language: str, model: str) -> tuple[dict, dict]:
    """One full check: the agent's investigation, then the rule 5 reply check (with the
    pre-written reply if the agent's fails or the check couldn't finish) and the credits.
    Shared by `investigate` and the scorecard, so both judge exactly the same way."""
    run = await investigate(evidence, language, model)
    verdict = run["verdict"]
    if verdict is None:
        why = run["error"] or run["outcome"]
        verdict = incomplete_verdict(language, why)
        run["reply_check"] = "used the pre-written reply (check incomplete)"
    else:
        problems = check_family_reply(verdict["family_reply"])
        if problems:
            verdict["family_reply"] = FALLBACK_REPLIES[language][verdict["verdict"]]
            run["reply_check"] = f"agent's reply replaced, it {'; '.join(problems)}"
        else:
            run["reply_check"] = "passed"
        run["credits"] = add_credits(verdict, evidence.credits, language)
    run["web_searches"], run["search_cost"] = evidence.web_searches, evidence.search_cost
    run["visits"], run["expands"] = evidence.visits, evidence.expands
    return verdict, run


def main() -> None:
    parser = argparse.ArgumentParser(
        prog="investigate", description="Check a suspicious email, text, or screenshot for scams."
    )
    parser.add_argument("file", type=Path, help="an .eml email file, a .txt text file, a picture, or a voice note")
    parser.add_argument("--lang", choices=["en", "es"], default="en", help="language of the family reply")
    parser.add_argument("--practice", action="store_true",
                        help=f"practice run on the cheap model ({PRACTICE_MODEL}); testing only, not for real checks")
    args = parser.parse_args()

    # The key comes from .env, into this process only. Without it, stop: the SDK
    # could otherwise fall back to the owner's personal Claude login.
    load_dotenv(PROJECT_ROOT / ".env")
    if not os.environ.get("ANTHROPIC_API_KEY"):
        sys.exit("ANTHROPIC_API_KEY is not set. Run: cp .env.example .env  then add your key.")

    try:
        evidence = load(args.file, language_hint=args.lang)
    except CannotCheck as error:
        sys.exit(f"Can't check that file: {error}")

    model = PRACTICE_MODEL if args.practice else MODEL
    if args.practice:
        print(f"*** PRACTICE RUN on {PRACTICE_MODEL}: for testing only, not for real checks ***")
    print(f"Checking {evidence.source_name} ({evidence.kind})...\n", flush=True)
    verdict, run = asyncio.run(check(evidence, args.lang, model))
    run["page_screenshots"] = save_page_screenshots(evidence.page_screenshots)

    print(f"=== Reply for the family ({LANGUAGE_NAMES[args.lang]}) ===")
    print(verdict["family_reply"])
    print("\n=== Technical report ===")
    print(render_report(verdict, run))
    if run["error"]:
        print(f"Error: {run['error']}")
    # The evidence only ever lived in memory; it's gone when the program ends (rule 6).
