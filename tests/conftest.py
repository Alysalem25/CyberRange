
import pytest

from app import app


@pytest.fixture
def test_app(tmp_path):
    original_config = {
        "TESTING": app.config.get("TESTING"),
        "SECRET_KEY": app.config.get("SECRET_KEY"),
        "DATABASE": app.config.get("DATABASE"),
        "UPLOAD_FOLDER": app.config.get("UPLOAD_FOLDER"),
    }

    app.config.update(
        TESTING=True,
        SECRET_KEY="test-only-secret-key",
        DATABASE=str(tmp_path / "test_cyberrange.sqlite"),
        UPLOAD_FOLDER=str(tmp_path / "uploads"),
    )

    yield app

    app.config.update(original_config)


@pytest.fixture
def client(test_app):
    with test_app.test_client() as test_client:
        # This request triggers the app's database setup and demo-user creation.
        test_client.get("/login")
        yield test_client


@pytest.fixture
def player_user(test_app, client):
    from app import db

    with test_app.app_context():
        user = db().execute(
            "SELECT id, username, email, role FROM users WHERE username = ?",
            ("maya",),
        ).fetchone()

        return dict(user)
