"""Run one investigation. Every safety setting (docs/safety-rules.md) lives here, in one place."""

from __future__ import annotations

from collections.abc import AsyncIterator
from typing import Any

from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    ResultMessage,
    SystemMessage,
    ToolUseBlock,
    create_sdk_mcp_server,
    query,
)

from . import corrections
from .aftercare import DID
from .intake import Evidence
from .prompts import READ_REPLY_PROMPT, READ_REPLY_SCHEMA, SYSTEM_PROMPT, reply_content, user_content
from .tools import build_tools
from .verdict import VERDICT_SCHEMA

MODEL = "claude-opus-5-5"  # real checks
# Practice runs only (`investigate --practice`): about 40 times cheaper, weaker judgment.
# For checking that things run, never for verdicts the family relies on.
PRACTICE_MODEL = "claude-haiku-5-5"
MAX_TURNS = 16  # M2 added page visits
MAX_BUDGET_USD = 0.40  # per investigation; the SDK's estimate can overshoot a little
READ_MAX_TURNS = 3  # reading a reply (M6): one answer, no tools
READ_MAX_BUDGET_USD = 0.05
SERVER_NAME = "scamcheck"
# The SDK adds this tool itself when output_format is set; it's how the agent hands
# back the final verdict in our format.
STRUCTURED_OUTPUT_TOOL = "StructuredOutput"


class UnexpectedTools(RuntimeError):
    """The agent could see a tool that isn't ours (rule 2). The run is stopped."""


def build_options(server: Any, allowed_tools: list[str], model: str = MODEL, *, system_prompt: str = SYSTEM_PROMPT,
                  schema: dict = VERDICT_SCHEMA, max_turns: int = MAX_TURNS,
                  max_budget_usd: float = MAX_BUDGET_USD) -> ClaudeAgentOptions:
    """Every run (a check, or reading a reply) is built here, with the same safety settings."""
    return ClaudeAgentOptions(
        model=model,
        system_prompt=system_prompt,
        setting_sources=[],  # don't load ~/.claude settings or this repo's CLAUDE.md
        mcp_servers={SERVER_NAME: server} if server is not None else {},
        tools=[],  # no built-in tools: no shell, files, or web (rule 2)
        allowed_tools=allowed_tools + [STRUCTURED_OUTPUT_TOOL],
        permission_mode="dontAsk",  # anything not pre-approved is denied, never prompted
        max_turns=max_turns,
        max_budget_usd=max_budget_usd,
        output_format={"type": "json_schema", "schema": schema},
        env={
            "ENABLE_TOOL_SEARCH": "false",  # few tools: load them up front
            "CLAUDE_CODE_SKIP_PROMPT_HISTORY": "1",  # no transcript on disk (rule 6)
            # Never load the owner's claude.ai connectors (Gmail, Drive...) into the agent (rule 2).
            "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
        },
    )


async def _one_message(content: list[dict[str, Any]]) -> AsyncIterator[dict[str, Any]]:
    # Pictures can only be sent this way: as a stream of messages (here, just one).
    yield {"type": "user", "message": {"role": "user", "content": content}}


async def investigate(evidence: Evidence, language: str, model: str = MODEL) -> dict[str, Any]:
    tools = build_tools(evidence)
    server = create_sdk_mcp_server(name=SERVER_NAME, version="0.1.0", tools=tools)
    allowed = [f"mcp__{SERVER_NAME}__{t.name}" for t in tools]
    # The owner's corrections of earlier wrong answers (M6), on every check.
    options = build_options(server, allowed, model,
                            system_prompt=SYSTEM_PROMPT + corrections.prompt_section(corrections.load()))
    return await _run(user_content(evidence, language), options, allowed, model)


async def read_reply(words: str, model: str = MODEL) -> tuple[list[str] | None, dict[str, Any]]:
    """What a family member's reply says they did (M6), as menu choices only. No tools at
    all: the run sees nothing but the answer format. (None, run) if it couldn't be read."""
    options = build_options(None, [], model, system_prompt=READ_REPLY_PROMPT, schema=READ_REPLY_SCHEMA,
                            max_turns=READ_MAX_TURNS, max_budget_usd=READ_MAX_BUDGET_USD)
    run = await _run(reply_content(words), options, [], model)
    answer = run.get("verdict")
    did = answer.get("did") if isinstance(answer, dict) else None
    if not isinstance(did, list):
        return None, run
    chosen = [key for key in DID if key in did]  # menu choices only, in menu order
    return (chosen or None), run


async def _run(content: list[dict[str, Any]], options: ClaudeAgentOptions, allowed: list[str],
               model: str) -> dict[str, Any]:
    run: dict[str, Any] = {
        "model": model, "verdict": None, "outcome": "not started", "turns": 0, "cost": None,
        "tools_seen": [], "steps": [], "error": None,
    }
    try:
        async for message in query(prompt=_one_message(content), options=options):
            if isinstance(message, SystemMessage) and message.subtype == "init":
                # Rule 2 check: the agent must see our tools and nothing else.
                seen = list(message.data.get("tools", []))
                run["tools_seen"] = seen
                unexpected = sorted(set(seen) - set(allowed) - {STRUCTURED_OUTPUT_TOOL})
                if unexpected:
                    raise UnexpectedTools(f"agent could see tools that aren't ours: {unexpected}")
            elif isinstance(message, AssistantMessage):
                for block in message.content:
                    if isinstance(block, ToolUseBlock) and block.name != STRUCTURED_OUTPUT_TOOL:
                        name = block.name.removeprefix(f"mcp__{SERVER_NAME}__")
                        inputs = ", ".join(f"{k}={str(v)[:60]!r}" for k, v in block.input.items())
                        run["steps"].append(f"{name}({inputs})")
            elif isinstance(message, ResultMessage):
                run["outcome"] = message.subtype
                run["turns"] = message.num_turns
                run["cost"] = message.total_cost_usd
                run["usage"] = dict(message.usage or {})  # token counts only, no content
                if message.stop_reason == "refusal":
                    run["outcome"] = "refused by the model's safety check"
                elif not message.is_error and message.structured_output:
                    run["verdict"] = message.structured_output
    except UnexpectedTools as error:
        run["outcome"] = "stopped"
        run["error"] = str(error)
    except Exception as error:  # query() raises after an error result (e.g. a limit was hit)
        run["error"] = f"{type(error).__name__}: {error}"
    return run
