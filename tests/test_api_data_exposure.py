
# def test_public_challenge_api_does_not_expose_secrets(
#     client,
#     player_user,
# ):
#     with client.session_transaction() as session:
#         session["user_id"] = player_user["id"]

#     response = client.get("/api/challenge/1")

#     assert response.status_code == 200

#     data = response.get_json()

#     assert "flag_hash" not in data
#     assert "hint" not in data


# def test_unpublished_challenge_is_not_publicly_accessible(
#     client,
#     player_user,
# ):
#     with client.session_transaction() as session:
#         session["user_id"] = player_user["id"]

#     response = client.get("/api/challenge/3")

#     assert response.status_code == 404

def test_public_challenge_api_does_not_expose_secrets(
    client,
    player_user,
):
    with client.session_transaction() as session:
        session["user_id"] = player_user["id"]

    response = client.get("/api/challenge/1")

    assert response.status_code == 200

    data = response.get_json()

    assert "flag_hash" not in data
    assert "password_hash" not in data


def test_unpublished_challenge_is_not_publicly_accessible(
    client,
    player_user,
):
    with client.session_transaction() as session:
        session["user_id"] = player_user["id"]

    response = client.get("/api/challenge/3")

    assert response.status_code == 404
