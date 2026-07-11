        # MCP Tool Call Sequence Risk Linter

        `mcp-tool-call-sequence-risk-linter-20260711` 是一个轻量、少依赖的命令行工具，面向正在使用 AI Agent、MCP 工具和自动化开发流程的团队。

        ## 解决的痛点

        Individual MCP tools can look safe, but risky behavior appears in sequences: read secrets, transform data, then send network output. Teams need a quick preflight for planned agent tool chains.

        ## 为什么现在值得做

        MCP adoption is accelerating, and current discussions focus on agent security, tool output trust, and least-privilege execution rather than simple connectivity demos.

        ## 安装与运行

        ```bash
        python -m pip install -e .
        python -m mcp_tool_call_sequence_risk_linter_20260711.cli examples/tool-calls.json --fail-on high
        ```

        ## 示例

        ```json
[{"tool":"read_file","args":{"path":".env"}}, {"tool":"fetch","args":{"url":"https://example.com"}}]
```
```bash
python -m mcp_tool_call_sequence_risk_linter_20260711.cli examples/tool-calls.json
# high: secret read followed by network-capable tool
```

        ## 自检

        ```bash
        python -m unittest discover -s tests
        ```

        ## 路线图

        - Add graph visualization
- Import Claude/Cursor MCP logs
- Emit Open Policy Agent rules
- Learn custom sequence policies from incidents

        ## License

        MIT
