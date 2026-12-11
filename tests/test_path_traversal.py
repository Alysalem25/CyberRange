
def test_cannot_download_file_outside_upload_folder(
    client,
    player_user,
    test_app,
    tmp_path,
):
    secret_file = tmp_path / "secret.txt"
    secret_file.write_text("PRIVATE_TEST_DATA")

    with client.session_transaction() as session:
        session["user_id"] = player_user["id"]

    response = client.get(
        "/challenge-file/%2e%2e%2fsecret.txt"
    )

    assert response.status_code in (400, 403, 404)
    assert b"PRIVATE_TEST_DATA" not in response.data
