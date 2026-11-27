import os
import tempfile
import pytest
import pytest_asyncio
import httpx
from httpx import ASGITransport

from storage.db import Database
from gateway.main import app
from upstream.mock_service import app as upstream_app

TEST_JWT_SECRET = "veritasgate-test-secret-key-32bytes-long-super-secure!"

@pytest.fixture
def temp_db():
    fd, path = tempfile.mkstemp(suffix=".db")
    os.close(fd)
    db = Database(path)
    creds = db.seed_demo_data(jwt_secret=TEST_JWT_SECRET)
    yield db, creds, path
    if os.path.exists(path):
        try:
            os.remove(path)
        except Exception:
            pass

@pytest_asyncio.fixture(loop_scope="function")
async def test_client(temp_db):
    db, creds, db_path = temp_db

    # Configure gateway app state with temp DB and in-process upstream transport
    upstream_transport = ASGITransport(app=upstream_app)
    upstream_client = httpx.AsyncClient(transport=upstream_transport, base_url="http://127.0.0.1:9000")

    # Start lifespan of gateway app
    async with app.router.lifespan_context(app):
        # Override app state with test singletons
        app.state.db = db
        app.state.pdp.jwt_secret = TEST_JWT_SECRET
        app.state.pdp.store = db
        app.state.pdp.reset_windows()

        app.state.telemetry.store = db
        app.state.telemetry.cooldown_sec = 60.0
        app.state.telemetry.reset()

        app.state.worker.store = db
        app.state.worker.queue = app.state.telemetry.queue

        app.state.http_client = upstream_client
        app.state.credentials = creds

        gateway_transport = ASGITransport(app=app)
        async with httpx.AsyncClient(transport=gateway_transport, base_url="http://test") as client:
            yield client, db, creds

    await upstream_client.aclose()
