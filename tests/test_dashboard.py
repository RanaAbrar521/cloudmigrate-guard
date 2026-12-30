"""Exercise actual dashboard code and user selections without a live cloud."""

import json
from pathlib import Path

from streamlit.testing.v1 import AppTest

APP = Path(__file__).resolve().parents[1] / "app" / "dashboard.py"


def test_demo_dashboard_renders_and_filters():
    app = AppTest.from_file(str(APP), default_timeout=30).run()
    assert not app.exception
    assert app.title[0].value == "CloudMigrate Guard"
    assert len(app.metric) == 4
    assert int(app.metric[0].value.replace(",", "")) > 0
    app.sidebar.selectbox[0].select("critical").run()
    assert not app.exception
    app.sidebar.checkbox[0].uncheck().run()
    assert not app.exception


def test_upload_mode_waits_for_user_files():
    app = AppTest.from_file(str(APP), default_timeout=30).run()
    app.sidebar.radio[0].set_value("Upload CloudTrail logs").run()
    assert not app.exception
    assert len(app.metric) == 0
    assert any("Upload CloudTrail" in element.value for element in app.info)


def test_uploaded_log_runs_through_same_engine():
    event = {
        "eventID": "upload-example",
        "eventTime": "2026-12-20T00:00:00Z",
        "eventName": "StopLogging",
        "eventSource": "cloudtrail.amazonaws.com",
        "awsRegion": "us-east-1",
        "recipientAccountId": "111122223333",
        "userIdentity": {
            "type": "IAMUser",
            "arn": "arn:aws:iam::111122223333:user/reviewer",
            "accountId": "111122223333",
        },
        "requestParameters": {"name": "demo"},
        "readOnly": False,
    }
    app = AppTest.from_file(str(APP), default_timeout=30).run()
    app.sidebar.radio[0].set_value("Upload CloudTrail logs").run()
    app.file_uploader[0].set_value(
        [("events.json", json.dumps({"Records": [event]}).encode(), "application/json")]
    ).run()
    assert not app.exception
    assert app.metric[0].value == "1"
    assert int(app.metric[2].value) >= 1


def test_malformed_upload_reports_error():
    app = AppTest.from_file(str(APP), default_timeout=30).run()
    app.sidebar.radio[0].set_value("Upload CloudTrail logs").run()
    app.file_uploader[0].set_value([("broken.json", b"{", "application/json")]).run()
    assert not app.exception
    assert any("No valid" in element.value for element in app.error)
