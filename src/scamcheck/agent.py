"""Run one investigation. Every safety setting from CLAUDE.md lives here, in one place."""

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

from .intake import Evidence
from .prompts import SYSTEM_PROMPT, user_content
from .tools import build_tools
from .verdict import VERDICT_SCHEMA

MODEL = "claude-opus-5-5"  # real checks
# Practice runs only (`investigate --practice`): about 40 times cheaper, weaker judgment.
# For checking that things run, never for verdicts the family relies on.
PRACTICE_MODEL = "claude-haiku-5-5"
MAX_TURNS = 16  # M2 added page visits
MAX_BUDGET_USD = 0.40  # per investigation; the SDK's estimate can overshoot a little
SERVER_NAME = "scamcheck"
# The SDK adds this tool itself when output_format is set; it's how the agent hands
# back the final verdict in our format.
STRUCTURED_OUTPUT_TOOL = "StructuredOutput"


class UnexpectedTools(RuntimeError):
    """The agent could see a tool that isn't ours (rule 2). The run is stopped."""


def build_options(server: Any, allowed_tools: list[str], model: str = MODEL) -> ClaudeAgentOptions:
    return ClaudeAgentOptions(
        model=model,
        system_prompt=SYSTEM_PROMPT,
        setting_sources=[],  # don't load ~/.claude settings or this repo's CLAUDE.md
        mcp_servers={SERVER_NAME: server},
        tools=[],  # no built-in tools: no shell, files, or web (rule 2)
        allowed_tools=allowed_tools + [STRUCTURED_OUTPUT_TOOL],
        permission_mode="dontAsk",  # anything not pre-approved is denied, never prompted
        max_turns=MAX_TURNS,
        max_budget_usd=MAX_BUDGET_USD,
        output_format={"type": "json_schema", "schema": VERDICT_SCHEMA},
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
    options = build_options(server, allowed, model)

    run: dict[str, Any] = {
        "model": model, "verdict": None, "outcome": "not started", "turns": 0, "cost": None,
        "tools_seen": [], "steps": [], "error": None,
    }
    try:
        async for message in query(prompt=_one_message(user_content(evidence, language)), options=options):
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
