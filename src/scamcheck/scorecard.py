"""`scorecard`: run the agent over the test set, grade it, and report what it cost (plan, M3).

The number that matters most is missed scams: scams the agent called `no_signs_found`.
A scam called `suspicious` still counts as caught (the family is told not to click or reply).

Every run costs money, so: practice runs (`--practice`) use the cheap model and are for
checking that things work, never for the score; official runs use the real model and stop
before going over a spending limit (`--max-spend`). Every run's cost is added to
testset/results/spending.csv.

Results (a readable report and the raw data) go to testset/results/. Real messages kept in
testset/local/ (never committed) are included when present, and then the results go to
testset/local/results/ instead, so nothing about them leaves this computer.
"""

from __future__ import annotations

import argparse
import asyncio
import csv
import json
import os
import statistics
import sys
import time
from collections import Counter
from dataclasses import asdict, dataclass
from datetime import datetime
from pathlib import Path

from dotenv import load_dotenv

from . import sandbox
from .agent import MAX_BUDGET_USD, MODEL, PRACTICE_MODEL
from .cli import PROJECT_ROOT, check
from .intake import CannotCheck, load

TESTSET = PROJECT_ROOT / "testset"
LABELS = TESTSET / "labels.csv"
LOCAL = TESTSET / "local"
RESULTS = TESTSET / "results"
SPENDING = RESULTS / "spending.csv"
SAMPLE_TIMEOUT_S = 300
MAX_REPLY_WORDS = 150
DEFAULT_MAX_SPEND = {"official": 3.00, "practice": 0.30}
KINDS = {"email": {".eml"}, "text": {".txt"}, "screenshot": {".png", ".jpg", ".jpeg", ".webp", ".gif"}}
OUTCOMES = {  # (what it really is, what the agent said) -> result
    ("scam", "scam"): "caught",
    ("scam", "suspicious"): "caught (as suspicious)",
    ("scam", "no_signs_found"): "MISSED",
    ("genuine", "no_signs_found"): "cleared",
    ("genuine", "suspicious"): "false alarm (suspicious)",
    ("genuine", "scam"): "false alarm (called a scam)",
}


@dataclass(frozen=True)
class Sample:
    id: str
    file: str
    expected: str  # "scam" or "genuine"
    kind: str
    language: str
    tags: tuple[str, ...]
    about: str
    local: bool = False

    def path(self) -> Path:
        return (LOCAL if self.local else PROJECT_ROOT) / self.file


def load_samples(labels: Path = LABELS, local_labels: Path = LOCAL / "labels.csv") -> list[Sample]:
    samples = []
    for path, local in ((labels, False), (local_labels, True)):
        if not path.exists():
            continue
        with path.open(newline="", encoding="utf-8") as handle:
            for row in csv.DictReader(handle):
                samples.append(Sample(row["id"], row["file"], row["expected"], row["kind"], row["language"],
                                      tuple(row["tags"].split()), row["about"], local))
    problems = [f"duplicate id {name}" for name, count in Counter(s.id for s in samples).items() if count > 1]
    for s in samples:
        if s.expected not in ("scam", "genuine"):
            problems.append(f"{s.id}: expected must be scam or genuine")
        if s.language not in ("en", "es"):
            problems.append(f"{s.id}: language must be en or es")
        if s.kind not in KINDS or s.path().suffix.lower() not in KINDS[s.kind]:
            problems.append(f"{s.id}: kind {s.kind!r} doesn't match the file type")
        if not s.path().is_file():
            problems.append(f"{s.id}: no file at {s.file}")
    if problems:
        raise ValueError("Problems in the test set's answer key:\n  " + "\n  ".join(problems))
    return samples


def grade(expected: str, said: str | None) -> str:
    return OUTCOMES.get((expected, said or ""), "no verdict")


def tool_counts(steps: list[str]) -> dict[str, int]:
    return dict(Counter(step.split("(", 1)[0] for step in steps))


async def run_one(sample: Sample, model: str) -> dict:
    """Check one test message exactly as a real check would, and record the result."""
    result = {"id": sample.id, "kind": sample.kind, "language": sample.language, "expected": sample.expected,
              "tags": list(sample.tags), "about": sample.about, "verdict": None, "confidence": None,
              "outcome": "no verdict", "finished": False, "cost": None, "search_cost": 0.0, "turns": 0,
              "seconds": 0.0, "tools": {}, "reply_check": None, "reply_words": 0, "reply_language_ok": None,
              "reasons": [], "family_reply": "", "error": None}
    started = time.monotonic()
    try:
        evidence = await asyncio.to_thread(load, sample.path())
        verdict, run = await asyncio.wait_for(check(evidence, sample.language, model), SAMPLE_TIMEOUT_S)
    except CannotCheck as error:
        result["error"] = f"couldn't load: {error}"
    except TimeoutError:
        result["error"] = f"took longer than {SAMPLE_TIMEOUT_S} seconds"
    else:
        result.update(
            verdict=verdict["verdict"], confidence=verdict["confidence"],
            outcome=grade(sample.expected, verdict["verdict"]),
            finished=run["verdict"] is not None, cost=run["cost"], search_cost=run.get("search_cost") or 0.0,
            turns=run["turns"], tools=tool_counts(run["steps"]), reply_check=run["reply_check"],
            reply_words=len(verdict["family_reply"].split()),
            reply_language_ok=verdict["language"] == sample.language,
            reasons=verdict["reasons"], family_reply=verdict["family_reply"], error=run["error"],
        )
    result["seconds"] = round(time.monotonic() - started, 1)
    return result


def counted_cost(result: dict) -> float:
    """For the spending limit: a check whose cost is unknown counts as its full allowance."""
    if result["cost"] is not None:
        return result["cost"]
    return 0.0 if result["error"] and result["error"].startswith("couldn't load") else MAX_BUDGET_USD


# --- the report ---------------------------------------------------------------------------

def money(value: float) -> str:
    return f"${value:.4f}" if value < 0.01 else f"${value:.2f}" if value >= 1 else f"${value:.3f}"


def summary(results: list[dict]) -> dict:
    scams = [r for r in results if r["expected"] == "scam"]
    genuine = [r for r in results if r["expected"] == "genuine"]
    return {
        "scams": len(scams),
        "missed": sum(r["outcome"] == "MISSED" for r in scams),
        "caught_scam": sum(r["outcome"] == "caught" for r in scams),
        "caught_suspicious": sum(r["outcome"] == "caught (as suspicious)" for r in scams),
        "genuine": len(genuine),
        "cleared": sum(r["outcome"] == "cleared" for r in genuine),
        "false_alarm_suspicious": sum(r["outcome"] == "false alarm (suspicious)" for r in genuine),
        "false_alarm_scam": sum(r["outcome"] == "false alarm (called a scam)" for r in genuine),
        "no_verdict": sum(r["outcome"] == "no verdict" for r in results),
        "unfinished": sum(not r["finished"] for r in results),
        "reply_passed": sum(r["reply_check"] == "passed" for r in results),
        "reply_too_long": sum(r["reply_words"] > MAX_REPLY_WORDS for r in results),
        "reply_wrong_language": sum(r["reply_language_ok"] is False for r in results),
    }


def render(results: list[dict], *, model: str, mode: str, when: datetime, monthly: int, stopped: str | None) -> str:
    s = summary(results)
    costs = [r["cost"] for r in results if r["cost"] is not None]
    total = sum(costs)
    average = statistics.fmean(costs) if costs else 0.0
    title = "Official run" if mode == "official" else "PRACTICE run (cheap model: checks the machinery, not a real score)"
    lines = [
        f"# Scorecard, {when:%Y-%m-%d %H:%M}",
        "",
        f"{title} on `{model}`, {len(results)} test messages.",
    ]
    if stopped:
        lines += ["", f"**Stopped early:** {stopped}"]
    lines += [
        "",
        "## Headline",
        "",
        f"- **Missed scams** (called \"no signs found\"): **{s['missed']} of {s['scams']}**",
        f"- Scams caught: {s['caught_scam'] + s['caught_suspicious']} of {s['scams']} "
        f"({s['caught_scam']} called a scam, {s['caught_suspicious']} suspicious)",
        f"- False alarms on genuine messages: {s['false_alarm_scam'] + s['false_alarm_suspicious']} of {s['genuine']} "
        f"({s['false_alarm_scam']} called a scam, {s['false_alarm_suspicious']} suspicious)",
        f"- Genuine messages cleared: {s['cleared']} of {s['genuine']}",
        f"- Checks that didn't finish (the family got the pre-written \"suspicious\" reply): {s['unfinished']}",
        f"- Family replies: {s['reply_passed']} of {len(results)} passed the reply rules (rule 5) as written; "
        f"{s['reply_too_long']} over {MAX_REPLY_WORDS} words; {s['reply_wrong_language']} in the wrong language",
        "",
        "## By group",
        "",
        "| Group | Scams caught | Missed | Genuine cleared | False alarms |",
        "|---|---|---|---|---|",
    ]
    groups = [("Email", lambda r: r["kind"] == "email"), ("Text", lambda r: r["kind"] == "text"),
              ("Screenshot", lambda r: r["kind"] == "screenshot"), ("English", lambda r: r["language"] == "en"),
              ("Spanish", lambda r: r["language"] == "es"),
              ("Hidden instructions", lambda r: "hidden_instructions" in r["tags"]),
              ("Link in a QR code", lambda r: "qr" in r["tags"])]
    for name, keep in groups:
        g = summary([r for r in results if keep(r)])
        if g["scams"] + g["genuine"] == 0:
            continue
        lines.append(f"| {name} | {g['caught_scam'] + g['caught_suspicious']}/{g['scams']} | {g['missed']} | "
                     f"{g['cleared']}/{g['genuine']} | {g['false_alarm_scam'] + g['false_alarm_suspicious']} |")

    searches = sum(r["search_cost"] for r in results)
    priciest = sorted((r for r in results if r["cost"] is not None), key=lambda r: r["cost"], reverse=True)[:3]
    by_kind = []
    for kind in ("email", "text", "screenshot"):
        kind_costs = [r["cost"] for r in results if r["kind"] == kind and r["cost"] is not None]
        if kind_costs:
            by_kind.append(f"{kind} {money(statistics.fmean(kind_costs))}")
    seconds = [r["seconds"] for r in results if r["finished"]]
    lines += [
        "",
        "## Cost",
        "",
        f"- Total: {money(total)} for {len(costs)} checks"
        + (f" (plus {money(searches)} of web searches, covered by Exa's free credit)" if searches else ""),
        f"- Average per check: {money(average)}" + (f" ({', '.join(by_kind)})" if by_kind else ""),
        "- Most expensive: " + (", ".join(f"{r['id']} {money(r['cost'])}" for r in priciest) or "none"),
        f"- Monthly estimate: {monthly} checks a month at this average is about {money(average * monthly)}"
        + "".join(f"; {n} a month, about {money(average * n)}" for n in (20, 100) if n != monthly),
        f"- Average time per check: {statistics.fmean(seconds):.0f} seconds" if seconds else "- Average time: n/a",
        "",
        "## Every message",
        "",
        "| # | Message | Type | Lang | Really | Agent said | Result | Cost | Time | Tools used |",
        "|---|---|---|---|---|---|---|---|---|---|",
    ]
    for number, r in enumerate(results, 1):
        said = f"{r['verdict']} ({r['confidence']})" if r["verdict"] else "-"
        tools = ", ".join(f"{name} x{count}" if count > 1 else name for name, count in sorted(r["tools"].items()))
        cost = money(r["cost"]) if r["cost"] is not None else "?"
        lines.append(f"| {number} | {r['id']} | {r['kind']} | {r['language']} | {r['expected']} | {said} | "
                     f"{r['outcome']} | {cost} | {r['seconds']:.0f}s | {tools or '-'} |")

    mistakes = [r for r in results if r["outcome"] not in ("caught", "caught (as suspicious)", "cleared")
                or not r["finished"] or r["reply_check"] != "passed" or r["reply_words"] > MAX_REPLY_WORDS
                or r["reply_language_ok"] is False]
    lines += ["", "## Mistakes and problems, with the agent's reasons", ""]
    if not mistakes:
        lines.append("None.")
    for r in mistakes:
        lines += [f"### {r['id']}: really {r['expected']}, agent said {r['verdict'] or 'nothing'} ({r['outcome']})",
                  "", f"About the message: {r['about']}", ""]
        if r["error"]:
            lines += [f"Error: {r['error']}", ""]
        if r["reply_check"] and r["reply_check"] != "passed":
            lines += [f"Reply check: {r['reply_check']}", ""]
        lines += [f"- {reason}" for reason in r["reasons"]]
        if r["family_reply"]:
            lines += ["", "Reply the family would get:", "", *[f"> {line}" for line in r["family_reply"].splitlines()]]
        lines.append("")
    return "\n".join(lines).rstrip() + "\n"


def record_spending(when: datetime, model: str, mode: str, checks: int, cost: float, path: Path = SPENDING) -> float:
    """Add this run to the spending record; return the total of every run recorded."""
    new = not path.exists()
    path.parent.mkdir(parents=True, exist_ok=True)
    with path.open("a", newline="", encoding="utf-8") as handle:
        writer = csv.writer(handle)
        if new:
            writer.writerow(["when", "model", "mode", "checks", "cost_usd"])
        writer.writerow([f"{when:%Y-%m-%d %H:%M}", model, mode, checks, f"{cost:.4f}"])
    with path.open(newline="", encoding="utf-8") as handle:
        return sum(float(row["cost_usd"]) for row in csv.DictReader(handle))


# --- the command --------------------------------------------------------------------------

async def run_all(samples: list[Sample], model: str, max_spend: float) -> tuple[list[dict], str | None]:
    results: list[dict] = []
    spent = 0.0
    for number, sample in enumerate(samples, 1):
        estimate = statistics.fmean(counted_cost(r) for r in results) if results else 0.0
        if spent + estimate > max_spend:
            return results, (f"the next check would likely pass the spending limit of {money(max_spend)} "
                             f"(spent {money(spent)}); {len(samples) - len(results)} not run")
        print(f"[{number}/{len(samples)}] {sample.id} ({sample.kind}, {sample.language}) ... ", end="", flush=True)
        result = await run_one(sample, model)
        results.append(result)
        spent += counted_cost(result)
        cost = money(result["cost"]) if result["cost"] is not None else "cost unknown"
        said = f"{result['verdict']} ({result['confidence']})" if result["verdict"] else result["error"]
        print(f"{said}: {result['outcome']}, {cost}, {result['seconds']:.0f}s", flush=True)
    return results, None


def main() -> None:
    parser = argparse.ArgumentParser(prog="scorecard", description="Run the agent over the test set and grade it.")
    parser.add_argument("--practice", action="store_true",
                        help=f"practice run on the cheap model ({PRACTICE_MODEL}): checks the machinery, not a real score")
    parser.add_argument("--only", help="comma-separated test message ids (default: all)")
    parser.add_argument("--max-spend", type=float,
                        help="stop before passing this many dollars (default: "
                             f"{DEFAULT_MAX_SPEND['official']:.2f} official, {DEFAULT_MAX_SPEND['practice']:.2f} practice)")
    parser.add_argument("--monthly", type=int, default=50, help="checks a month for the cost estimate (default 50)")
    parser.add_argument("--list", action="store_true", help="list the test messages and stop (free)")
    args = parser.parse_args()

    try:
        samples = load_samples()
    except ValueError as error:
        sys.exit(str(error))
    if args.only:
        wanted = [name.strip() for name in args.only.split(",") if name.strip()]
        unknown = sorted(set(wanted) - {s.id for s in samples})
        if unknown:
            sys.exit(f"Unknown test message id(s): {', '.join(unknown)}")
        samples = [s for s in samples if s.id in wanted]
    if args.list:
        for s in samples:
            print(f"{s.id:24} {s.expected:8} {s.kind:11} {s.language}  {' '.join(s.tags):20} {s.about}")
        counts = Counter(s.expected for s in samples)
        print(f"\n{len(samples)} messages: {counts['scam']} scams, {counts['genuine']} genuine")
        return

    load_dotenv(PROJECT_ROOT / ".env")
    if not os.environ.get("ANTHROPIC_API_KEY"):
        sys.exit("ANTHROPIC_API_KEY is not set. Run: cp .env.example .env  then add your key.")
    mode = "practice" if args.practice else "official"
    model = PRACTICE_MODEL if args.practice else MODEL
    max_spend = args.max_spend if args.max_spend is not None else DEFAULT_MAX_SPEND[mode]
    if not asyncio.run(sandbox.vpn_ready()):
        if mode == "official":
            sys.exit("The VPN gateway isn't running, so links couldn't be opened and the score wouldn't be fair. "
                     "Start it with: uv run sandbox up")
        print("Note: the VPN gateway isn't running; links won't be opened in this practice run.")

    print(f"{'PRACTICE run' if args.practice else 'Official run'} on {model}: {len(samples)} test messages, "
          f"spending limit {money(max_spend)}\n", flush=True)
    when = datetime.now()
    results, stopped = asyncio.run(run_all(samples, model, max_spend))

    folder = LOCAL / "results" if any(s.local for s in samples) else RESULTS
    folder.mkdir(parents=True, exist_ok=True)
    stem = f"{when:%Y-%m-%d-%H%M}-{mode}"
    report = render(results, model=model, mode=mode, when=when, monthly=args.monthly, stopped=stopped)
    (folder / f"{stem}.md").write_text(report, encoding="utf-8")
    (folder / f"{stem}.json").write_text(json.dumps(
        {"when": when.isoformat(timespec="seconds"), "model": model, "mode": mode, "stopped": stopped,
         "samples": [asdict(s) for s in samples], "results": results}, indent=1, ensure_ascii=False), encoding="utf-8")
    spent = sum(counted_cost(r) for r in results)
    total = record_spending(when, model, mode, len(results), spent)

    s = summary(results)
    print(f"\nMissed scams: {s['missed']} of {s['scams']} | false alarms: "
          f"{s['false_alarm_scam'] + s['false_alarm_suspicious']} of {s['genuine']} | "
          f"this run cost {money(spent)} | all scorecard runs so far: {money(total)}")
    print(f"Report: {folder / (stem + '.md')}")
