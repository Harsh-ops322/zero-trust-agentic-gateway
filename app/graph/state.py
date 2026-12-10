from typing import Annotated, TypedDict

from langchain_core.messages import AnyMessage
from langgraph.graph.message import add_messages


class PendingCall(TypedDict):
    id: str
    name: str
    args: dict
    action: str
    reason: str


class AgentState(TypedDict, total=False):
    messages: Annotated[list[AnyMessage], add_messages]
    role: str
    owner: str
    context: list[str]
    blocked: bool
    pending: list[PendingCall]
