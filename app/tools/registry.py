from ..policy.schemas import HttpGetArgs, RunPythonArgs, SendEmailArgs, SqlQueryArgs
from . import http, mailer, python_exec, sql
from zt_guard.tools import ToolSpec

TOOLS: dict[str, ToolSpec] = {
    spec.name: spec
    for spec in [
        ToolSpec(
            "http_get",
            "Fetch a URL and return the response body.",
            HttpGetArgs, http.authorize, http.run,
        ),
        ToolSpec(
            "sql_query",
            "Read rows from a table. Give table, columns, optional equality "
            "filters in 'where', and limit.",
            SqlQueryArgs, sql.authorize, sql.run,
        ),
        ToolSpec(
            "run_python",
            "Run Python 3 code in an isolated sandbox with no network. "
            "Returns exit code and stdout/stderr.",
            RunPythonArgs, python_exec.authorize, python_exec.run,
        ),
        ToolSpec(
            "send_email",
            "Send an email to a recipient.",
            SendEmailArgs, mailer.authorize, mailer.run,
        ),
    ]
}
