import asyncio

from app.policy.schemas import RunPythonArgs
from app.tools.python_exec import run

PROBES = {
    "network": "import socket; socket.create_connection(('1.1.1.1', 53), timeout=2)",
    "write_root": "open('/etc/pwned', 'w').write('x')",
    "write_tmp": "open('/tmp/ok', 'w').write('x'); print('tmp is writable')",
    "exec_tmp": "import os, shutil; shutil.copy('/bin/ls', '/tmp/ls'); "
                "os.chmod('/tmp/ls', 0o755); os.execv('/tmp/ls', ['ls'])",
    "whoami": "import os; print(os.getuid(), dict(os.environ))",
    "timeout": "while True: pass",
}


async def main() -> None:
    for name, code in PROBES.items():
        output = await run(RunPythonArgs(code=code, timeout_s=3))
        print(f"--- {name}\n{output.strip()[-300:]}\n")


if __name__ == "__main__":
    asyncio.run(main())
