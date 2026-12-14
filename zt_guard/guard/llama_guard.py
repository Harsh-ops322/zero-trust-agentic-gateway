import httpx

MAX_CHARS = 6000


async def check(text: str, client: httpx.AsyncClient, *, url: str, model: str,
                timeout_s: float = 60) -> str | None:
    resp = await client.post(
        f"{url}/api/chat",
        json={
            "model": model,
            "messages": [{"role": "user", "content": text[:MAX_CHARS]}],
            "stream": False,
            "options": {"temperature": 0},
        },
        timeout=timeout_s,
    )
    resp.raise_for_status()
    verdict = resp.json()["message"]["content"].strip().split()
    if verdict and verdict[0].lower() == "unsafe":
        return f"llama_guard:{verdict[1] if len(verdict) > 1 else 'unsafe'}"
    return None
