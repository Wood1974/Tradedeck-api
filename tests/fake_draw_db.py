"""In-memory stand-in for the Supabase admin client, just enough for the draw photo routes."""
from types import SimpleNamespace


class Q:
    def __init__(self, db, name):
        self.db, self.name, self.f, self.op, self.row = db, name, [], "select", None
    def select(self, *a, **k): return self
    def eq(self, c, v): self.f.append((c, v)); return self
    def limit(self, n): return self
    def insert(self, row): self.op, self.row = "insert", row; return self
    def update(self, row): self.op, self.row = "update", row; return self
    def _match(self): return [r for r in self.db.tables.setdefault(self.name, []) if all(r.get(c) == v for c, v in self.f)]
    def execute(self):
        if self.op == "insert":
            row = {"id": f"{self.name}-{len(self.db.tables.setdefault(self.name, [])) + 1}", **self.row}
            self.db.tables[self.name].append(row); return SimpleNamespace(data=[row])
        if self.op == "update":
            for r in self._match(): r.update(self.row)
            return SimpleNamespace(data=self._match())
        return SimpleNamespace(data=[dict(r) for r in self._match()])


class Bucket:
    def __init__(self, files): self.files = files
    def upload(self, path, data, opts=None): self.files[path] = data
    def download(self, path): return self.files[path]


class FakeDB:
    def __init__(self):
        self.files = {}
        self.tables = {
            "draws": [{"id": "d1", "job_id": "s1", "payee_id": "worker", "status": "pending"},
                      {"id": "d2", "job_id": "s1", "payee_id": "worker", "status": "pending"},
                      {"id": "dc", "job_id": "s1", "payee_id": "worker", "status": "approved"}],
            "draw_schedules": [{"id": "s1", "owner_id": "owner", "payee_id": "worker"}],
        }
        self.storage = SimpleNamespace(from_=lambda b: Bucket(self.files))
        self.auth = SimpleNamespace(get_user=lambda token: SimpleNamespace(user=SimpleNamespace(id=token)))
    def table(self, name): return Q(self, name)
