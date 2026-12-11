
from io import BytesIO
from pathlib import Path

import pytest
from werkzeug.datastructures import FileStorage
from werkzeug.exceptions import BadRequest

from app import save_upload


def test_save_upload_rejects_disallowed_extension(test_app):
    upload = FileStorage(
        stream=BytesIO(b"malicious content"),
        filename="malware.exe",
    )

    with test_app.app_context():
        with pytest.raises(BadRequest) as exc:
            save_upload(upload)

    assert exc.value.code == 400


def test_save_upload_sanitizes_filename(test_app):
    upload = FileStorage(
        stream=BytesIO(b"safe test content"),
        filename="../../payload.txt",
    )

    with test_app.app_context():
        stored_filename = save_upload(upload)

    upload_dir = Path(test_app.config["UPLOAD_FOLDER"]).resolve()
    saved_file = (upload_dir / stored_filename).resolve()

    # The stored filename must not contain path separators.
    assert "/" not in stored_filename
    assert "\\" not in stored_filename

    # The saved file must remain inside UPLOAD_FOLDER.
    assert saved_file.parent == upload_dir
    assert saved_file.exists()

    # The original traversal path must not be preserved.
    assert stored_filename.endswith("_payload.txt")


def test_save_upload_generates_unique_stored_names(test_app):
    first_upload = FileStorage(
        stream=BytesIO(b"first file"),
        filename="report.txt",
    )
    second_upload = FileStorage(
        stream=BytesIO(b"second file"),
        filename="report.txt",
    )

    with test_app.app_context():
        first_name = save_upload(first_upload)
        second_name = save_upload(second_upload)

    assert first_name != second_name

    upload_dir = Path(test_app.config["UPLOAD_FOLDER"])

    assert (upload_dir / first_name).exists()
    assert (upload_dir / second_name).exists()
