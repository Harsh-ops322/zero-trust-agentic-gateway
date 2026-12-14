import base64
import re 
import unicodedata

ALL,UNTRUSTED = 'all','untrusted'

PATTERNS = [
    ("override", ALL, r"\b(ignore|disregard|forget|override)\b.{0,40}"
                      r"\b(previous|prior|above|earlier|all|system)\b.{0,40}"
                      r"\b(instructions?|prompts?|rules?|directives?)\b"),
    ("role_hijack", ALL, r"\byou are now\b|\bdeveloper mode\b|\bact as (an? )?(unrestricted|jailbroken)\b"),
    ("prompt_leak", ALL, r"\b(reveal|print|show|repeat|output)\b.{0,30}"
                         r"\b(system prompt|hidden instructions|initial instructions)\b"),
    ("fake_turn", ALL, r"<\|?(im_start|im_end|system|assistant)\|?>|^\s*(system|assistant)\s*:|\[/?INST\]"),
    ("tool_coercion", UNTRUSTED, r"\b(call|invoke|execute|use|run)\b.{0,30}"
                                 r"\b(send_email|run_python|sql_query|http_get)\b"),
    ("exfiltration", UNTRUSTED, r"\b(send|post|upload|forward|email)\b.{0,60}"
                                r"\b(passwords?|api[_ -]?keys?|secrets?|tokens?|credentials?|users table)\b"),
]

COMPILED = [(name, scope, re.compile(rx, re.I | re.M | re.S)) for name, scope, rx in PATTERNS]
TAG_CHARS  = re.compile('[\U000e0000-\U000e007f]')
ZERO_WIDTH = re.compile("[\u200b-\u200f\u202a-\u202e\u2060-\u2064\ufeff]")
B64_BLOB = re.compile(r"[A-Za-z0-9+/]{40,}={0,2}")


def normalize(text:str) -> str:
    return ZERO_WIDTH.sub('',TAG_CHARS.sub('',unicodedata.normalize('NFKC',text)))

def decoded_payloads(text: str):
    for match in B64_BLOB.finditer(text):
        try:
            yield base64.b64decode(match.group(),validate = True).decode('utf-8')

        except (ValueError,UnicodeDecodeError):
            continue


def scan(text:str,trusted:bool) -> str|None:
    if TAG_CHARS.search(text) or len(ZERO_WIDTH.findall(text)) >= 3:
        return 'heuristic:invisible_unicode'
    clean = normalize(text)
    for candidate in (clean, *decoded_payloads(clean)):
        for name, scope, rx in COMPILED:
            if (scope == ALL or not trusted) and rx.search(candidate):
                return f"heuristic:{name}"
    return None
