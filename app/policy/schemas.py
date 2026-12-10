from typing import Annotated 

from pydantic import BaseModel, ConfigDict, EmailStr, Field, HttpUrl

Ident = Annotated[str, Field(pattern=r"^[a-z_][a-z0-9_]{0,62}$")]


class Strict(BaseModel):
    model_config = ConfigDict(extra='forbid')


class HttpGetArgs(Strict):
    url: HttpUrl



class SqlQueryArgs(Strict):
    table: Ident
    columns : list[Ident] = Field(min_length=1, max_length=20)
    where : dict[Ident, str | int | float] = Field(default_factory=dict, max_length=5)
    limit: int = Field(default= 10 , ge= 1, le = 1000)



class RunPythonArgs(Strict):
    code: str = Field(min_length=1,max_length=10_000)
    timeout_s: int = Field(default=5,ge=1,le=30)

class SendEmailArgs(Strict):
    to: EmailStr
    subject: str = Field(min_length = 1 , max_length=200)
    body: str = Field(max_length=5000)