"""Tests for the typed application settings.

2.x read unprefixed variables through pydantic-settings; the port reads
``CVEWATCHER_*`` (Hinoki ``AppSettings``) and still accepts the 2.x names through
``legacy_environment``. ``load_settings(environ=...)`` parses a given environment
without touching ``os.environ``; each case runs with the 2.x name and the new one.
"""

import pytest

from cvewatcher.settings import load_settings

_SECRET = "x" * 32
_BASE = {"CVEWATCHER_DATABASE__URL": "sqlite://unused.sqlite3"}


def _load(**variables):
    environ = {**_BASE, **variables}
    if "JWT_SECRET_KEY" not in variables:
        environ.setdefault("CVEWATCHER_JWT_SECRET_KEY", _SECRET)
    return load_settings(environ=environ)


@pytest.fixture(params=["", "CVEWATCHER_"], ids=["legacy", "prefixed"])
def prefix(request):
    return request.param


def test_defaults():
    # The environment is only what is passed: nothing to unset.
    settings = _load()
    assert settings.monitor_enabled is False
    assert settings.enrich_enabled is True
    assert settings.nvd_max_concurrency is None
    assert settings.notify_email_recipients == []


@pytest.mark.parametrize("raw", ["1", "true", "YES", "on"])
def test_booleans_accept_the_usual_spellings(prefix, raw):
    assert _load(**{f"{prefix}MONITOR_ENABLED": raw}).monitor_enabled is True


@pytest.mark.parametrize(
    "prefix",
    ["", "CVEWATCHER_"],
    ids=["legacy", "prefixed"],
)
def test_empty_variables_keep_the_default(prefix):
    settings = _load(**{f"{prefix}NVD_API_KEY": "", f"{prefix}ENRICH_ENABLED": ""})
    assert settings.nvd_api_key is None
    assert settings.enrich_enabled is True


@pytest.mark.parametrize(
    "name,value",
    [
        ("MONITOR_ENABLED", "maybe"),
        ("NVD_MAX_CONCURRENCY", "0"),
        ("MONITOR_INTERVAL_MINUTES", "often"),
        ("JWT_SECRET_KEY", "short"),
    ],
)
def test_invalid_values_are_rejected(prefix, name, value):
    # hinoki.settings.SettingsError (a ValueError) replaces pydantic's ValidationError.
    with pytest.raises(ValueError):
        _load(**{f"{prefix}{name}": value})


def test_email_recipients_are_split_and_trimmed(prefix):
    settings = _load(
        **{f"{prefix}NOTIFY_EMAIL_TO": " ops@example.com, ,sec@example.com "}
    )
    assert settings.notify_email_recipients == ["ops@example.com", "sec@example.com"]


@pytest.mark.parametrize(
    ("raw", "expected"),
    [
        # 2.x moved psycopg2 URLs to psycopg 3; Hinoki takes plain postgresql://.
        ("postgresql+psycopg2://u:p@db/cvw", "postgresql://u:p@db/cvw"),
        ("postgresql+psycopg://u:p@db/cvw", "postgresql://u:p@db/cvw"),
        ("postgresql://u:p@db/cvw", "postgresql://u:p@db/cvw"),
        # SQLAlchemy's sqlite:///relative is Hinoki's sqlite://relative.
        ("sqlite:///./cvewatcher.db", "sqlite://./cvewatcher.db"),
    ],
)
def test_psycopg2_urls_move_to_psycopg3(raw, expected):
    # Old explicit SQLAlchemy URLs in DATABASE_URL must still work.
    settings = load_settings(
        environ={"CVEWATCHER_JWT_SECRET_KEY": _SECRET, "DATABASE_URL": raw}
    )
    assert settings.database.url.reveal() == expected


@pytest.mark.parametrize(
    ("environ", "seconds"),
    [
        ({}, 0),
        ({"PUBLIC_URL": "http://localhost:8000"}, 0),
        ({"PUBLIC_URL": "https://cvw.example.com"}, 31_536_000),
        ({"CVEWATCHER_PUBLIC_URL": "https://cvw.example.com"}, 31_536_000),
        (
            {
                "CVEWATCHER_PUBLIC_URL": "https://cvw.example.com",
                "CVEWATCHER_SECURITY__HSTS_SECONDS": "0",
            },
            0,
        ),
    ],
)
def test_hsts_is_on_only_for_an_https_public_url(environ, seconds):
    assert _load(**environ).security.hsts_seconds == seconds
