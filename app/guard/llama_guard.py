import httpx
from ..config import settings

MAX_CHARS = 6000

async def check(text: str,client:httpx.AsyncClient) -> str | None:
    resp = await client.post(
        f"{settings.ollama_url}/api/chat",
        json= {
            'model': settings.guard_model,
            'messages': [{'role': 'user','content': text[:MAX_CHARS]}],
            'stream': False,
            'options': {'temperature': 0},
        },
        timeout = 60,
    )
    resp.raise_for_status()
    verdict = resp.json()['message']['content'].strip().split()
    if verdict and verdict[0].lower()=='unsafe':
        return f'llama_guard:{verdict[1] if len(verdict) > 1 else 'unsafe'}'

    return None
    