"""Export the MCP tool contract as a versioned JSON Schema document.

``schemas/mcp-tools.json`` is generated from the running server definition so
client libraries in any language can validate requests and responses.

Bump ``CONTRACT_VERSION`` following semantic versioning:

- MAJOR: a tool, argument, or response field is removed or changes meaning.
- MINOR: a tool, optional argument, or response field is added.
- PATCH: descriptions change.

Usage::

    incident-agents-export-schema            # print to stdout
    incident-agents-export-schema out.json   # write a file
    incident-agents-export-schema --check schemas/mcp-tools.json
"""

from __future__ import annotations

import asyncio
import json
import sys
from pathlib import Path
from typing import Any

CONTRACT_VERSION = "1.2.0"


async def _collect() -> dict[str, Any]:
    from mcp import Client

    from incident_agents.mcp.server import mcp

    async with Client(mcp, raise_exceptions=True) as client:
        tools = (await client.list_tools()).tools
        templates = (await client.list_resource_templates()).resource_templates
    return {
        "$schema": "https://json-schema.org/draft/2020-12/schema",
        "title": "Incident Platform MCP contract",
        "contract_version": CONTRACT_VERSION,
        "transport": "streamable-http",
        "authentication": "Authorization: Bearer <application token>",
        "tools": [
            {
                "name": tool.name,
                "description": (tool.description or "").strip(),
                "input_schema": tool.input_schema,
                "output_schema": tool.output_schema,
            }
            for tool in sorted(tools, key=lambda item: item.name)
        ],
        "resource_templates": [
            {
                "uri_template": template.uri_template,
                "name": template.name,
                "description": (template.description or "").strip(),
                "mime_type": template.mime_type,
            }
            for template in sorted(templates, key=lambda item: item.uri_template)
        ],
    }


def build_contract() -> dict[str, Any]:
    return asyncio.run(_collect())


def render(contract: dict[str, Any]) -> str:
    return json.dumps(contract, indent=2, sort_keys=True) + "\n"


def main(argv: list[str] | None = None) -> int:
    args = list(sys.argv[1:] if argv is None else argv)
    text = render(build_contract())
    if args and args[0] == "--check":
        target = Path(args[1] if len(args) > 1 else "schemas/mcp-tools.json")
        if not target.is_file() or target.read_text(encoding="utf-8") != text:
            print(
                f"{target} is out of date. Run: incident-agents-export-schema {target}",
                file=sys.stderr,
            )
            return 1
        return 0
    if args:
        Path(args[0]).parent.mkdir(parents=True, exist_ok=True)
        Path(args[0]).write_text(text, encoding="utf-8")
    else:
        sys.stdout.write(text)
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
