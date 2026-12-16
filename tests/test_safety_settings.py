"""The safety settings (docs/safety-rules.md), the rule 2 tool list, and the practice model guard."""

import sys
from pathlib import Path

import pytest
from helpers import call, qr_png

from scamcheck import cli
from scamcheck.agent import MODEL, PRACTICE_MODEL, STRUCTURED_OUTPUT_TOOL, build_options
from scamcheck.intake import Evidence, load
from scamcheck.tools import build_tools
from scamcheck.verdict import VERDICT_SCHEMA

SAMPLES = Path(__file__).resolve().parents[1] / "samples"
PLANNED_TOOLS = ["parse_email", "extract_links", "lookalike_check", "phone_info", "decode_qr",
                 "domain_info", "reputation_check", "search_reports", "expand_link", "visit_page"]


def test_only_the_planned_tools_exist():
    tools = build_tools(Evidence(kind="text", source_name="x"))
    assert [t.name for t in tools] == PLANNED_TOOLS


def test_every_tool_is_marked_read_only():
    for t in build_tools(Evidence(kind="text", source_name="x")):
        assert t.annotations.read_only_hint is True, t.name


def test_agent_options_keep_every_safety_setting():
    allowed = [f"mcp__scamcheck__{name}" for name in PLANNED_TOOLS]
    options = build_options(server={"type": "sdk"}, allowed_tools=allowed)
    assert options.tools == []  # no shell, files, or web
    assert options.setting_sources == []  # no ~/.claude settings, no CLAUDE.md
    assert options.permission_mode == "dontAsk"
    assert options.allowed_tools == allowed + [STRUCTURED_OUTPUT_TOOL]
    assert options.max_turns and options.max_budget_usd
    assert options.env["CLAUDE_CODE_SKIP_PROMPT_HISTORY"] == "1"  # no transcripts on disk
    assert options.env["ENABLE_CLAUDEAI_MCP_SERVERS"] == "false"  # no claude.ai connectors
    assert options.output_format == {"type": "json_schema", "schema": VERDICT_SCHEMA}


def test_real_checks_never_default_to_the_practice_model():
    assert MODEL != PRACTICE_MODEL
    assert build_options(server={"type": "sdk"}, allowed_tools=[]).model == MODEL


def test_refuses_to_start_without_an_api_key(monkeypatch):
    monkeypatch.setattr(cli, "load_dotenv", lambda *args, **kwargs: None)  # don't read .env
    monkeypatch.delenv("ANTHROPIC_API_KEY", raising=False)
    monkeypatch.setattr(sys, "argv", ["investigate", str(SAMPLES / "banreservas-text.txt")])
    with pytest.raises(SystemExit) as stopped:
        cli.main()
    assert "ANTHROPIC_API_KEY" in str(stopped.value)


def test_tools_on_the_samples():
    parse_email, extract_links, *_ = build_tools(load(SAMPLES / "fake-paypal.eml"))
    error, facts = call(parse_email)
    assert not error and facts["from_address"] == "service@paypa1-support.example.org"
    error, links = call(extract_links)
    assert not error and links["count"] == 1

    text_tools = build_tools(load(SAMPLES / "banreservas-text.txt"))
    assert call(text_tools[0])[0]  # parse_email on a text: error
    assert call(text_tools[4])[0]  # decode_qr with no pictures: error
    error, facts = call(text_tools[3], {"number": "809-555-0147"})
    assert not error and facts["country"] == "Dominican Republic"
    assert call(text_tools[2], {"address": ""})[0]  # lookalike_check with nothing: error

    screenshot_tools = build_tools(load(SAMPLES / "usps-screenshot.png"))
    assert call(screenshot_tools[1])[0]  # extract_links on a screenshot needs the read text


def test_decode_qr_tool_reads_pictures_in_the_evidence():
    evidence = Evidence(kind="screenshot", source_name="x", pictures=[qr_png("https://pay.example.com/x")])
    error, result = call(build_tools(evidence)[4])
    assert not error and result["codes_found"] == 1
    assert result["codes"][0]["picture"] == 1


def test_env_example_has_no_values():
    """Rule 7: the template that goes to GitHub never holds a real key (those go in .env)."""
    template = (SAMPLES.parent / ".env.example").read_text()
    filled = [line.split("=")[0] for line in template.splitlines()
              if "=" in line and not line.lstrip().startswith("#") and line.split("=", 1)[1].strip()]
    assert filled == [], f"keys filled in .env.example: {filled}"
