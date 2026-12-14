from pathlib import Path

import yaml


class ACL:
    def __init__(self, source: Path | str | dict, api_keys: dict[str, str] | None = None) -> None:
        raw = source if isinstance(source, dict) else yaml.safe_load(Path(source).read_text(encoding="utf-8"))
        self.api_keys: dict[str, str] = api_keys or {}
        self.roles = {name: self._resolve(name, raw["roles"]) for name in raw["roles"]}

    @classmethod
    def _resolve(cls, name: str, roles: dict) -> dict:
        role = roles[name]
        base = cls._resolve(role["inherits"], roles) if role.get("inherits") else {}
        return {**base, **(role.get("tools") or {})}

    def principal(self, api_key: str) -> str | None:
        return self.api_keys.get(api_key)

    def rule(self, role: str, tool: str) -> dict | None:
        return self.roles.get(role, {}).get(tool)
