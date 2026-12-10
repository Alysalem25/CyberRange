
def test_player_cannot_view_another_team(client, player_user):
    # Maya belongs to team 1, not team 2.
    with client.session_transaction() as session:
        session["user_id"] = player_user["id"]

    response = client.get("/team/2")

    assert response.status_code == 403


def test_player_cannot_view_another_team_activity(
    client, player_user
):
    with client.session_transaction() as session:
        session["user_id"] = player_user["id"]

    response = client.get("/api/team/2/activity")

    assert response.status_code == 403
