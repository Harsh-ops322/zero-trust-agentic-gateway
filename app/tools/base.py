from dataclasses import dataclass
from typing import Awaitable, Callable

from pydantic import BaseModel

Authorizer = Callable[[BaseModel, dict], tuple[str, str]]
# takes argument and rules and returns allow and reason
Runner = Callable[[BaseModel], Awaitable[str]]
#runner is an async function  that takes arga and return text 

class ToolError(Exception):
    pass
# the one error that means the tool  failed 


@dataclass(frozen=True)
class ToolSpec:
    name: str
    description: str
    schema: type[BaseModel]
    authorize: Authorizer
    run: Runner
# a read only box describing one tool 

    def openai_schema(self) -> dict:
        return {
            "type": "function",
            "function": {
                "name": self.name,
                "description": self.description,
                "parameters": self.schema.model_json_schema(),
            },
        }

        # turns the tool  to  the fuction  the ai understands turns pydantic into json 