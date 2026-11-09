"""In-memory stand-ins for the Supabase client, used by the Checkr tests."""
import uuid
from datetime import datetime, timezone
from types import SimpleNamespace


class FakeQuery:
    def __init__(self, rows):
        self.rows, self.f, self.mode, self.arg, self.lim, self.order_key = rows, [], "select", None, None, None

    def select(self, *_a): self.mode = "select"; return self
    def eq(self, c, v): self.f.append((c, v)); return self
    def gte(self, c, v): self.f.append((c, v, "gte")); return self
    def order(self, c, desc=False): self.order_key = (c, desc); return self
    def limit(self, n): self.lim = n; return self
    def insert(self, row): self.mode, self.arg = "insert", row; return self
    def update(self, patch): self.mode, self.arg = "update", patch; return self

    def execute(self):
        def ok(r, f):
            return str(r.get(f[0], "")) >= f[1] if len(f) == 3 else r.get(f[0]) == f[1]

        match = [r for r in self.rows if all(ok(r, f) for f in self.f)]
        if self.mode == "insert":
            row = {"id": str(uuid.uuid4()), "created_at": datetime.now(timezone.utc).isoformat(), **self.arg}
            self.rows.append(row)
            return SimpleNamespace(data=[row])
        if self.mode == "update":
            for r in match:
                r.update(self.arg)
            return SimpleNamespace(data=match)
        if self.order_key:
            match.sort(key=lambda r: r.get(self.order_key[0], ""), reverse=self.order_key[1])
        return SimpleNamespace(data=match[: self.lim] if self.lim else match)


class FakeDb:
    def __init__(self, user_id="user-1"):
        self.tables, self.user_id = {}, user_id
        self.auth = SimpleNamespace(get_user=lambda token: SimpleNamespace(user=SimpleNamespace(id=self.user_id)))

    def table(self, name): return FakeQuery(self.tables.setdefault(name, []))
