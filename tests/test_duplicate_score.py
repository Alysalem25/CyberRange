
# def test_correct_submission_awards_score_only_once(
#     client,
#     player_user,
#     test_app,
# ):
#     with client.session_transaction() as session:
#         session["user_id"] = player_user["id"]

#     first_response = client.post(
#         "/submit/1",
#         data={"flag": "flag{cookie_crumbs}"},
#         follow_redirects=True,
#     )

#     second_response = client.post(
#         "/submit/1",
#         data={"flag": "flag{cookie_crumbs}"},
#         follow_redirects=True,
#     )

#     assert first_response.status_code == 200
#     assert second_response.status_code == 200

#     from app import db

#     with test_app.app_context():
#         solves = db().execute(
#             """
#             SELECT COUNT(*) AS total
#             FROM solves
#             WHERE team_id = 1 AND challenge_id = 1
#             """
#         ).fetchone()

#     assert solves["total"] == 1

def test_correct_submission_awards_score_only_once(
    client,
    player_user,
    test_app,
):
    with client.session_transaction() as session:
        session["user_id"] = player_user["id"]
        csrf_token = session["csrf"]

    first_response = client.post(
        "/submit/1",
        data={
            "csrf_token": csrf_token,
            "flag": "flag{cookie_crumbs}",
        },
        follow_redirects=True,
    )

    second_response = client.post(
        "/submit/1",
        data={
            "csrf_token": csrf_token,
            "flag": "flag{cookie_crumbs}",
        },
        follow_redirects=True,
    )

    assert first_response.status_code == 200
    assert second_response.status_code == 200

    from app import db

    with test_app.app_context():
        solves = db().execute(
            """
            SELECT COUNT(*) AS total
            FROM solves
            WHERE team_id = 1 AND challenge_id = 1
            """
        ).fetchone()

    assert solves["total"] == 1
