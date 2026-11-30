"""LOCAL DEMO ONLY: the real Flask app with an in-memory database, so the browser test talks to the real server-side check.
    ESCROW_ENABLED=true python tests/demo_api.py 5057
Seeded: draw schedule s1 owned by 'owner' with payee 'worker'; draws d1, d2, d3 (pending), dc (approved).
The bearer token IS the user id ('worker' or 'owner'). Nothing here touches Supabase, Stripe or any network."""
import os, sys
from pathlib import Path

os.environ.setdefault("ESCROW_ENABLED", "true")
for k, v in {"SUPABASE_URL": "https://demo.invalid", "SUPABASE_SERVICE_KEY": "x", "STRIPE_SECRET_KEY": "sk_test_x",
             "STRIPE_WEBHOOK_SECRET": "x", "ANTHROPIC_API_KEY": "x"}.items():
    os.environ.setdefault(k, v)
sys.path.insert(0, str(Path(__file__).resolve().parent.parent))

import app as api
from tests.fake_draw_db import FakeDB

db = FakeDB()
db.tables["draws"].append({"id": "d3", "job_id": "s1", "payee_id": "worker", "status": "pending"})
api.supabase_admin = db

@api.app.after_request
def _cors(resp):
    resp.headers["Access-Control-Allow-Origin"] = "*"
    resp.headers["Access-Control-Allow-Headers"] = "Authorization, Content-Type"
    return resp

if __name__ == "__main__":
    api.app.run(host="127.0.0.1", port=int(sys.argv[1]) if len(sys.argv) > 1 else 5057)
