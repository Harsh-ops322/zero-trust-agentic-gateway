from functools import lru_cache

MALICIOUS = {"MALICIOUS", "INJECTION", "JAILBREAK", "LABEL_1"}
CHUNK = 1500


@lru_cache(maxsize=2)
def _classifier(model: str):
    from transformers import pipeline

    return pipeline("text-classification", model=model)


def check(text: str, model: str, threshold: float = 0.8) -> str | None:
    chunks = [text[i:i + CHUNK] for i in range(0, len(text), CHUNK)] or [""]
    for result in _classifier(model)(chunks, truncation=True, max_length=512):
        if result["label"].upper() in MALICIOUS and result["score"] >= threshold:
            return f"prompt_guard:{result['score']:.2f}"
    return None
