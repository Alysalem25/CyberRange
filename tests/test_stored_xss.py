
def test_challenge_description_is_html_escaped(
    client,
    player_user,
    test_app,
):
    from app import db

    payload = "<script>alert(1)</script>"

    with test_app.app_context():
        db().execute(
            "UPDATE challenges SET description = ? WHERE id = 1",
            (payload,),
        )
        db().commit()

    with client.session_transaction() as session:
        session["user_id"] = player_user["id"]

    response = client.get("/challenge/1")

    assert response.status_code == 200
    assert b"<script>alert(1)</script>" not in response.data
    assert b"&lt;script&gt;" in response.data


def test_dashboard_escapes_stored_announcement(
    client,
    player_user,
    test_app,
):
    from app import db

    payload = "<script>alert(1)</script>"

    with test_app.app_context():
        db().execute(
            """
            INSERT INTO announcements (author_id, title, body)
            VALUES (?, ?, ?)
            """,
            (player_user["id"], "Security test", payload),
        )
        db().commit()

    with client.session_transaction() as session:
        session["user_id"] = player_user["id"]

    response = client.get("/dashboard")

    assert response.status_code == 200
    assert b"<script>alert(1)</script>" not in response.data
    assert b"&lt;script&gt;" in response.data
