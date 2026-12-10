
import pytest


@pytest.mark.parametrize(
    "payload",
    [
        "'",
        "' OR 1=1 -- ",
    ],
)
def test_login_rejects_sql_injection_payloads(client, payload):
    response = client.post(
        "/login",
        data={
            "identity": payload,
            "password": "DefinitelyWrongPassword123!",
        },
        follow_redirects=True,
    )

    # Malformed SQL must not crash the application.
    assert response.status_code != 500

    # An invalid identity and password must not authenticate anyone.
    with client.session_transaction() as session:
        assert "user_id" not in session


def test_search_does_not_return_all_challenges(client, player_user):
    # Authenticate as a normal player.
    with client.session_transaction() as session:
        session["user_id"] = player_user["id"]

    # Get the expected number of challenges in the test database.
    from app import db

    with client.application.app_context():
        total_challenges = db().execute(
            "SELECT COUNT(*) FROM challenges"
        ).fetchone()[0]

    assert total_challenges > 0, "Test database needs challenge records"

    # This payload attempts to change the SQL WHERE condition.
    response = client.get(
        "/search",
        query_string={"q": "%' OR 1=1 -- "},
    )

    assert response.status_code == 200

    # Count how many challenge titles appear in the response.
    with client.application.app_context():
        titles = db().execute(
            "SELECT title FROM challenges"
        ).fetchall()

    page = response.get_data(as_text=True)

    displayed_titles = sum(
        1 for row in titles
        if row["title"] and row["title"] in page
    )

    # The injected query must not expose every challenge.
    assert displayed_titles < total_challenges, (
        "Possible SQL injection: search returned all challenge titles"
    )
