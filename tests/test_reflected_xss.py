
# def test_search_escapes_html_input(client):
#     payload = "<script>alert(1)</script>"

#     response = client.get(
#         "/search",
#         query_string={"q": payload},
#     )

#     assert response.status_code == 200
#     assert b"<script>alert(1)</script>" not in response.data
#     assert b"&lt;script&gt;" in response.data

def test_search_escapes_html_input(client, player_user):
    with client.session_transaction() as session:
        session["user_id"] = player_user["id"]

    payload = "<script>alert(1)</script>"

    response = client.get(
        "/search",
        query_string={"q": payload},
    )

    assert response.status_code == 200
    assert b"<script>alert(1)</script>" not in response.data
    assert b"&lt;script&gt;" in response.data
