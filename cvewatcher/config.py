"""The process' settings, loaded once.

Handlers and modules can read ``app.settings``; the services below them are plain
functions and classes shared by the server, the job worker and the tests, so
they read the same object through :func:`get_settings`.

``create_app(settings)`` makes its settings the current ones, so an application
built for a test with overrides and the services it calls agree. Tests that
change the environment call ``get_settings.cache_clear()``, which also drops
that choice.
"""

from functools import lru_cache

from cvewatcher.settings import CveWatcherSettings, load_settings

_chosen: CveWatcherSettings | None = None


@lru_cache
def _loaded() -> CveWatcherSettings:
    return load_settings()


def get_settings() -> CveWatcherSettings:
    return _chosen if _chosen is not None else _loaded()


def use_settings(settings: CveWatcherSettings) -> None:
    """Make ``settings`` the ones every service reads (``create_app`` does it)."""
    global _chosen
    _chosen = settings


def _cache_clear() -> None:
    global _chosen
    _chosen = None
    _loaded.cache_clear()


get_settings.cache_clear = _cache_clear  # type: ignore[attr-defined]
