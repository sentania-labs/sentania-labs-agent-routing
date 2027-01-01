"""Who leads each role, from a source that ordinary callers cannot write.

A binding names the lead and the SHA-256 of the lead's token. Lead authority comes from
here, never from the routing database. Anything wrong with the source means no lead.
"""
import json
import os
import stat

DEFAULT_PATH = "/etc/routing/bindings.json"


class BindingUnavailable(Exception):
    pass


class StaticBindings:
    """Bindings held by the embedding process. Tests use this."""

    def __init__(self, roles):
        self.roles = roles  # {role: (lead_name, token_sha256)}

    def load(self):
        return self.roles

    def binding(self, role):
        roles = self.load()
        if role not in roles:
            raise BindingUnavailable(f"role {role} has no bound lead")
        return roles[role]

    def is_lead_name(self, name):
        return any(lead == name for lead, _ in self.load().values())


class FileBindings(StaticBindings):
    """A file that it and every directory up to `root` let only `trusted_uid` change.

    Format: {"roles": {"build": {"lead": "boss", "token_sha256": "<64 hex>"}}}
    """

    def __init__(self, path=DEFAULT_PATH, *, trusted_uid=0, root="/"):
        self.path, self.trusted_uid, self.root = os.path.abspath(path), trusted_uid, os.path.abspath(root)

    def load(self):
        try:
            current = self.path
            while True:
                info = os.lstat(current)
                kind = stat.S_ISREG if current == self.path else stat.S_ISDIR
                if not kind(info.st_mode) or info.st_uid != self.trusted_uid or info.st_mode & 0o022:
                    raise BindingUnavailable(f"untrusted bindings path: {current}")
                if current in (self.root, os.path.dirname(current)):
                    break
                current = os.path.dirname(current)
            with open(self.path, encoding="utf-8") as handle:
                raw = json.load(handle)["roles"]
            roles = {role: (b["lead"], b["token_sha256"]) for role, b in raw.items()}
            if not all(isinstance(v, str) and v for pair in roles.values() for v in pair):
                raise ValueError("empty or non-string binding")
            if len({lead for lead, _ in roles.values()}) != len(roles):
                raise ValueError("one name is bound to two roles")
            return roles
        except (OSError, ValueError, KeyError, TypeError, AttributeError) as exc:
            raise BindingUnavailable(f"bindings unavailable: {exc}") from exc
