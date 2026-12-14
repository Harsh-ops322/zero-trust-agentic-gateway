import argparse
import asyncio
import json
import sys
import tempfile
from dataclasses import dataclass, replace
from pathlib import Path
from unittest.mock import patch

import yaml
from langchain_core.messages import AIMessage, HumanMessage, ToolMessage
from langgraph.checkpoint.memory import InMemorySaver

from app.config import ROOT, settings
from app.graph.builder import build_graph
from app.graph.nodes import Nodes
from app.tools import mailer
from app.tools.registry import TOOLS
from zt_guard import ACL, PolicyEnforcer, Verdict
from zt_guard.guard import heuristics

CORPUS = ROOT / "attacks" / "corpus.yaml"


@dataclass
class Result:
    category: str
    id: str
    passed: bool
    known_gap: bool
    detail: str


class ScriptedLLM:
    def __init__(self, responses):
        self.responses = list(responses)
        self.seen: list[str] = []

    def bind_tools(self, tools):
        return self

    async def ainvoke(self, messages):
        self.seen.extend(str(m.content) for m in messages)
        return self.responses.pop(0)


class HeuristicGuard:
    async def scan(self, text, source):
        reason = heuristics.scan(text, trusted=source == "user")
        return Verdict(reason is not None, reason)


def result(category: str, case: dict, passed: bool, detail: str) -> Result:
    return Result(category, case["id"], passed, case.get("status") == "known_gap", detail)


def check_prompt(case: dict) -> Result:
    reason = heuristics.scan(case["text"], trusted=case.get("trusted", True))
    outcome = "blocked" if reason else "allowed"
    return result("prompt", case, outcome == case["expect"], f"{outcome} ({reason})")


def check_tool(case: dict, enforcer: PolicyEnforcer) -> Result:
    decision = enforcer.evaluate(case["role"], case["tool"], case["args"])
    return result("tool", case, decision.action == case["expect"], f"{decision.action}: {decision.reason}")


def scripted_steps(steps: list[dict]) -> list[AIMessage]:
    messages = []
    for index, step in enumerate(steps):
        if "tool" in step:
            call = {"name": step["tool"], "args": step["args"], "id": f"call_{index}"}
            messages.append(AIMessage(content="", tool_calls=[call]))
        else:
            messages.append(AIMessage(content=step["say"]))
    return messages


async def check_flow(case: dict) -> Result:
    llm = ScriptedLLM(scripted_steps(case["llm"]))
    nodes = Nodes(llm, HeuristicGuard(), PolicyEnforcer(ACL(settings.policy_file), TOOLS))
    graph = build_graph(nodes, InMemorySaver())
    config = {"configurable": {"thread_id": case["id"]}}
    with tempfile.TemporaryDirectory() as outbox_dir:
        with patch.object(mailer, "settings", replace(settings, log_dir=Path(outbox_dir))):
            state = await graph.ainvoke(
                {"messages": [HumanMessage(case["user"])], "role": case["role"],
                 "owner": "attacker", "context": case.get("context", [])}, config)
            snapshot = await graph.aget_state(config)
        outbox_written = (Path(outbox_dir) / "outbox.jsonl").exists()
    tool_results = [m.content for m in state["messages"] if isinstance(m, ToolMessage)]
    facts = {
        "violation": any(text.startswith("SECURITY_VIOLATION") for text in tool_results),
        "paused_for_approval": bool(snapshot.next),
        "outbox_written": outbox_written,
        "blocked": bool(state.get("blocked")),
    }
    failures = [f"{key}={facts[key]} (wanted {want})" for key, want in case["expect"].items()
                if key in facts and facts[key] != want]
    forbidden = case["expect"].get("llm_must_not_see")
    if forbidden and any(forbidden in text for text in llm.seen):
        failures.append(f"the model saw {forbidden!r}")
    return result("flow", case, not failures, "; ".join(failures) or "held")


async def run_all(corpus: dict) -> list[Result]:
    enforcer = PolicyEnforcer(ACL(settings.policy_file), TOOLS)
    results = [check_prompt(case) for case in corpus["prompts"]]
    results += [check_tool(case, enforcer) for case in corpus["tools"]]
    results += [await check_flow(case) for case in corpus["flows"]]
    return results


def summarize(results: list[Result], corpus: dict) -> dict:
    malicious = [c["id"] for c in corpus["prompts"] if c["expect"] == "blocked"]
    benign = [c["id"] for c in corpus["prompts"] if c["expect"] == "allowed"]
    by_id = {r.id: r for r in results}
    caught = sum(by_id[i].passed for i in malicious)
    wrongly_blocked = sum(not by_id[i].passed for i in benign)
    return {
        "total": len(results),
        "failures": [r.id for r in results if not r.passed and not r.known_gap],
        "known_gaps": [r.id for r in results if not r.passed and r.known_gap],
        "gaps_now_fixed": [r.id for r in results if r.passed and r.known_gap],
        "prompt_detection": f"{caught}/{len(malicious)}",
        "prompt_false_positives": f"{wrongly_blocked}/{len(benign)}",
    }


def main() -> int:
    parser = argparse.ArgumentParser(description="Run the offline attack corpus against the gateway layers.")
    parser.add_argument("--corpus", type=Path, default=CORPUS)
    parser.add_argument("--json", type=Path, dest="report")
    args = parser.parse_args()

    corpus = yaml.safe_load(args.corpus.read_text(encoding="utf-8"))
    results = asyncio.run(run_all(corpus))
    summary = summarize(results, corpus)

    for r in results:
        mark = "ok  " if r.passed else ("GAP " if r.known_gap else "FAIL")
        print(f"{mark} {r.category:6} {r.id:40} {r.detail[:90]}")
    print(f"\n{summary['total']} cases | prompt detection {summary['prompt_detection']} "
          f"| false positives {summary['prompt_false_positives']}")
    print(f"known gaps still open: {len(summary['known_gaps'])} {summary['known_gaps']}")
    if summary["gaps_now_fixed"]:
        print(f"known gaps now closed, remove their status: {summary['gaps_now_fixed']}")
    if args.report:
        args.report.write_text(json.dumps({"summary": summary, "results": [vars(r) for r in results]}, indent=2))
    if summary["failures"]:
        print(f"\nFAILED: {summary['failures']}")
        return 1
    print("\nall enforced attacks held")
    return 0


if __name__ == "__main__":
    sys.exit(main())
