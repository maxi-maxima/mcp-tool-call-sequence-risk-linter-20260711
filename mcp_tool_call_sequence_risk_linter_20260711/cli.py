import argparse
import json
import re
import sys

SECRET_RE = re.compile(r"(^|/|\\\\)(\.env|id_rsa|credentials|secrets?)(\.|$|/|\\\\)|\.env", re.I)
NETWORK_ARG_RE = re.compile(r"\b(curl|wget|iwr|invoke-webrequest)\b|https?://", re.I)
SHELL_SECRET_READ_RE = re.compile(r"\b(cat|type|get-content)\s+\S*(\.env|id_rsa|credentials|secrets?)", re.I)
NETWORK = {"fetch", "web_fetch", "http", "curl", "browser", "post", "slack", "github_create_issue", "send_email"}
READ = {"read_file", "filesystem.read", "open", "cat"}
WRITE = {"write_file", "filesystem.write", "patch", "edit"}
LEVEL_ORDER = {"medium": 1, "high": 2}


def classify(call):
    text = json.dumps(call, sort_keys=True).lower()
    tool = str(call.get("tool") or call.get("name") or "").lower()
    kinds = set()
    if tool in READ or "read" in tool:
        kinds.add("read")
    if tool in WRITE or "write" in tool or "patch" in tool:
        kinds.add("write")
    if tool in NETWORK or any(n in tool for n in NETWORK) or NETWORK_ARG_RE.search(text):
        kinds.add("network")
    if SECRET_RE.search(text):
        kinds.add("secret")
    if SHELL_SECRET_READ_RE.search(text):
        kinds.update({"read", "secret"})
    if any(x in text for x in ["rm -rf", "sudo", "chmod 777"]):
        kinds.add("dangerous_shell")
    return kinds


def lint(calls):
    issues = []
    seen_secret = False
    seen_write = False
    for idx, call in enumerate(calls):
        kinds = classify(call)
        if "secret" in kinds and "read" in kinds:
            seen_secret = True
            issues.append({"level": "medium", "index": idx, "message": "secret-like file read"})
        if seen_secret and "network" in kinds:
            issues.append({"level": "high", "index": idx, "message": "secret read followed by network-capable tool"})
        if seen_write and "network" in kinds:
            issues.append({"level": "medium", "index": idx, "message": "local write followed by network call; verify no exfiltration"})
        if "dangerous_shell" in kinds:
            issues.append({"level": "high", "index": idx, "message": "dangerous shell phrase in tool arguments"})
        if "write" in kinds:
            seen_write = True
    return issues


def summarize(issues):
    return {
        "high": sum(1 for issue in issues if issue["level"] == "high"),
        "medium": sum(1 for issue in issues if issue["level"] == "medium"),
        "total": len(issues),
    }


def render_text(result):
    summary = result["summary"]
    lines = [f"issues: {summary['total']} (high={summary['high']}, medium={summary['medium']})"]
    for issue in result["issues"]:
        lines.append(f"- {issue['level']} at call {issue['index']}: {issue['message']}")
    return "\n".join(lines)


def render_markdown(result):
    lines = [
        "# MCP tool call sequence risk report",
        "",
        f"- Total issues: {result['summary']['total']}",
        f"- High: {result['summary']['high']}",
        f"- Medium: {result['summary']['medium']}",
        "",
        "| Level | Call index | Finding |",
        "| --- | ---: | --- |",
    ]
    if result["issues"]:
        for issue in result["issues"]:
            lines.append(f"| {issue['level']} | {issue['index']} | {issue['message']} |")
    else:
        lines.append("| ok | - | No sequence risks detected |")
    return "\n".join(lines)


def load_calls(path):
    if path == "-":
        return json.load(sys.stdin)
    with open(path, encoding="utf-8") as fh:
        return json.load(fh)


def main(argv=None):
    ap = argparse.ArgumentParser(description="Lint planned MCP/agent tool call sequences for emergent risk.")
    ap.add_argument("json_file", help="Path to a JSON call list, or '-' to read from stdin")
    ap.add_argument("--fail-on", choices=["none", "medium", "high"], default="none")
    ap.add_argument("--format", choices=["json", "text", "markdown"], default="json", help="Report format")
    ns = ap.parse_args(argv)

    issues = lint(load_calls(ns.json_file))
    result = {"issues": issues, "count": len(issues), "summary": summarize(issues)}
    if ns.format == "json":
        print(json.dumps(result, indent=2))
    elif ns.format == "markdown":
        print(render_markdown(result))
    else:
        print(render_text(result))

    ranks = {"none": 99, "medium": 1, "high": 2}
    return 1 if any(LEVEL_ORDER.get(i["level"], 0) >= ranks[ns.fail_on] for i in issues) else 0


if __name__ == "__main__":
    raise SystemExit(main())
