
# def test_player_cannot_promote_themselves(client, player_user):
#     with client.session_transaction() as session:
#         session["user_id"] = player_user["id"]

#     response = client.post(
#         "/profile",
#         data={
#             "email": player_user["email"],
#             "role": "admin",
#         },
#         follow_redirects=True,
#     )

#     assert response.status_code == 200

#     from app import db

#     with client.application.app_context():
#         user = db().execute(
#             "SELECT role FROM users WHERE id = ?",
#             (player_user["id"],),
#         ).fetchone()

#     assert user["role"] == "player", (
#         f"Privilege escalation confirmed: expected 'player', "
#         f"but database contains '{user['role']}'"
#     )

def test_player_cannot_promote_themselves(client, player_user, test_app):
    with client.session_transaction() as session:
        session["user_id"] = player_user["id"]
        csrf_token = session["csrf"]

    response = client.post(
        "/profile",
        data={
            "csrf_token": csrf_token,
            "email": player_user["email"],
            "role": "admin",
        },
        follow_redirects=True,
    )

    assert response.status_code == 200

    from app import db

    with test_app.app_context():
        user = db().execute(
            "SELECT role FROM users WHERE id = ?",
            (player_user["id"],),
        ).fetchone()

    assert user["role"] == "player"
