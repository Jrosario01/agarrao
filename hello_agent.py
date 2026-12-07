"""Milestone 0: a "hello agent".

Every agent has four parts. Each one is marked below:
  1. MODEL         which Claude model does the thinking
  2. TOOLS         the only actions the agent is able to take
  3. INSTRUCTIONS  the system prompt that tells it how to behave
  4. LOOP          think -> call a tool -> read the result -> repeat until done

Run:  uv run hello_agent.py
"""

import asyncio
import os
import sys
from typing import Any
from urllib.parse import urlparse

from claude_agent_sdk import (
    AssistantMessage,
    ClaudeAgentOptions,
    ResultMessage,
    TextBlock,
    ToolResultBlock,
    ToolUseBlock,
    UserMessage,
    create_sdk_mcp_server,
    query,
    tool,
)
from dotenv import load_dotenv

# --- Secrets ----------------------------------------------------------------
# Read ANTHROPIC_API_KEY from .env into this process only (not your shell).
# Without a key, stop here, so the SDK never falls back to another login.
load_dotenv()
if not os.environ.get("ANTHROPIC_API_KEY"):
    sys.exit("ANTHROPIC_API_KEY is not set. Run: cp .env.example .env  then add your key.")


# --- 2. TOOLS ---------------------------------------------------------------
# A tool is: a name, a description (Claude reads it to decide when to use the
# tool), an input schema, and a Python function that does the work.
# This one only looks at the text of the address. It never visits it.
@tool(
    "get_domain",
    "Return the domain name that a web address points to. "
    "Reads the address text only; never visits it.",
    {"url": str},
)
async def get_domain(args: dict[str, Any]) -> dict[str, Any]:
    url = args["url"].strip()
    if "://" not in url:  # urlparse only finds the host when a scheme is present
        url = "http://" + url
    try:
        host = urlparse(url).hostname
    except ValueError:
        host = None
    if not host or " " in host or "." not in host:  # a real domain has a dot and no spaces
        # is_error tells Claude the call failed, so it can react instead of guessing.
        return {"content": [{"type": "text", "text": "No domain found in that text."}], "is_error": True}
    return {"content": [{"type": "text", "text": host}]}


# Tools are handed to the agent through a small server that runs inside this
# Python process. The agent sees the tool as "mcp__hello__get_domain".
hello_server = create_sdk_mcp_server(name="hello", version="0.1.0", tools=[get_domain])


# --- 3. INSTRUCTIONS --------------------------------------------------------
SYSTEM_PROMPT = (
    "You are a test agent for a scam-checking project. "
    "When asked about a web address, call the get_domain tool to find its domain. "
    "Do not work out the domain yourself. "
    "Then answer in one or two short sentences."
)

# The task for this run. example.net is reserved for documentation, so this
# address can never belong to a real site.
PROMPT = "Which domain does this link really point to? https://paypal.com.account-verify.example.net/login"


async def main() -> None:
    options = ClaudeAgentOptions(
        # 1. MODEL
        model="claude-opus-5-5",
        # 3. INSTRUCTIONS: our system prompt, and nothing else.
        system_prompt=SYSTEM_PROMPT,
        setting_sources=[],  # don't load ~/.claude settings or this repo's CLAUDE.md
        # 2. TOOLS: our one custom tool, and no built-in tools at all.
        mcp_servers={"hello": hello_server},
        tools=[],  # removes shell, file, and web tools
        allowed_tools=["mcp__hello__get_domain"],  # pre-approve only our tool
        permission_mode="dontAsk",  # any other tool call is denied, never prompted
        # Limits: stop after 5 steps or about $0.25, whichever comes first.
        max_turns=5,
        max_budget_usd=0.25,
        env={
            # With one tool, load its definition up front instead of searching for it.
            "ENABLE_TOOL_SEARCH": "false",
            # Don't save a transcript of the run to ~/.claude (rule 6: no message content on disk).
            "CLAUDE_CODE_SKIP_PROMPT_HISTORY": "1",
            # Never load the owner's claude.ai connectors (Gmail, Drive...) into the agent.
            "ENABLE_CLAUDEAI_MCP_SERVERS": "false",
        },
    )

    print(f"[task] {PROMPT}\n")

    # 4. LOOP: query() runs the agent loop and yields a message at each step.
    try:
        async for message in query(prompt=PROMPT, options=options):
            if isinstance(message, AssistantMessage):  # Claude speaking or calling a tool
                for block in message.content:
                    if isinstance(block, ToolUseBlock):
                        print(f"[tool call]   {block.name}({block.input})")
                    elif isinstance(block, TextBlock) and block.text.strip():
                        print(f"[agent]       {block.text}")
            elif isinstance(message, UserMessage) and isinstance(message.content, list):
                for block in message.content:  # our tool's answer going back to Claude
                    if isinstance(block, ToolResultBlock):
                        print(f"[tool result] {block.content}")
            elif isinstance(message, ResultMessage):  # the loop has finished
                usage = message.usage or {}
                cost = message.total_cost_usd
                print(f"\n[done] {message.subtype}, {message.num_turns} turns")
                print(
                    f"[cost] {'$%.4f' % cost if cost is not None else 'unknown'}"
                    f"  (input tokens: {usage.get('input_tokens')},"
                    f" cached input read: {usage.get('cache_read_input_tokens')},"
                    f" output tokens: {usage.get('output_tokens')})"
                )
    except Exception as error:
        # query() raises after an error result, e.g. a turn or spend limit was hit.
        sys.exit(f"[error] {error}")


if __name__ == "__main__":
    asyncio.run(main())
