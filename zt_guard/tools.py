from dataclasses import dataclass
from typing import Awaitable, Callable

from pydantic import BaseModel, ConfigDict

Authorizer = Callable[[BaseModel, dict], tuple[str, str]]
Runner = Callable[[BaseModel], Awaitable[str]]


class ToolError(Exception):
    pass


class Strict(BaseModel):
    model_config = ConfigDict(extra="forbid")


def permit(args: BaseModel, rule: dict) -> tuple[str, str]:
    return "allow", "permitted by role"


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    schema: type[BaseModel]
    authorize: Authorizer = permit
    run: Runner | None = None

    def openai_schema(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.schema.model_json_schema(),
            },
        }
