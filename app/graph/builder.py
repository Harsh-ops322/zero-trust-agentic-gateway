from langgraph.graph import END, START, StateGraph

from .nodes import Nodes
from .state import AgentState


def after_guard(state: AgentState) -> str:
    return END if state["blocked"] else "agent"


def after_agent(state: AgentState) -> str:
    return "policy" if getattr(state["messages"][-1], "tool_calls", None) else END


def after_policy(state: AgentState) -> str:
    return "approval" if any(p["action"] == "review" for p in state["pending"]) else "execute"


def build_graph(nodes: Nodes, checkpointer):
    graph = StateGraph(AgentState)
    graph.add_node("input_guard", nodes.input_guard)
    graph.add_node("agent", nodes.agent)
    graph.add_node("policy", nodes.policy)
    graph.add_node("approval", nodes.approval)
    graph.add_node("execute", nodes.execute)

    graph.add_edge(START, "input_guard")
    graph.add_conditional_edges("input_guard", after_guard, ["agent", END])
    graph.add_conditional_edges("agent", after_agent, ["policy", END])
    graph.add_conditional_edges("policy", after_policy, ["approval", "execute"])
    graph.add_edge("approval", "execute")
    graph.add_edge("execute", "agent")
    return graph.compile(checkpointer=checkpointer)
