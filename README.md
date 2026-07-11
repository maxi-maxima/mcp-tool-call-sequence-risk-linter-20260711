        # MCP Tool Call Sequence Risk Linter

        `mcp-tool-call-sequence-risk-linter-20260711` is a small, dependency-light CLI for teams adopting AI agents, MCP tools, and automated developer workflows.

        ## Pain point

        Individual MCP tools can look safe, but risky behavior appears in sequences: read secrets, transform data, then send network output. Teams need a quick preflight for planned agent tool chains.

        ## Why now

        MCP adoption is accelerating, and current discussions focus on agent security, tool output trust, and least-privilege execution rather than simple connectivity demos.

        ## Install and run

        ```bash
        python -m pip install -e .
        python -m mcp_tool_call_sequence_risk_linter_20260711.cli examples/tool-calls.json --fail-on high --format text
        ```

        ## Example

        ```json
[{"tool":"read_file","args":{"path":".env"}}, {"tool":"fetch","args":{"url":"https://example.com"}}]
```
```bash
python -m mcp_tool_call_sequence_risk_linter_20260711.cli examples/tool-calls.json
# high: secret read followed by network-capable tool
```

Shell-style command arguments are scanned for common network egress commands
such as `curl`, `wget`, and `Invoke-WebRequest`, so a single shell call that
reads `.env` and posts it out is also flagged.

        ## Self-check

        ```bash
        python -m unittest discover -s tests
        ```

        ## Roadmap

        - Add graph visualization
- Import Claude/Cursor MCP logs
- Emit Open Policy Agent rules
- Learn custom sequence policies from incidents

        ## License

        MIT
