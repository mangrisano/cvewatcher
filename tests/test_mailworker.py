"""``python -m cvewatcher.mailworker`` runs Hinoki's mail worker only with SMTP."""

from cvewatcher import mailworker, worker


def _record_main(monkeypatch) -> list[list[str]]:
    calls: list[list[str]] = []

    def main(argv: list[str]) -> int:
        calls.append(argv)
        return 0

    monkeypatch.setattr(mailworker, "main", main)
    return calls


def test_without_smtp_it_exits_cleanly(monkeypatch, capsys):
    monkeypatch.setenv("CVEWATCHER_NOTIFY_EMAIL_HOST", "")
    calls = _record_main(monkeypatch)
    assert mailworker.run([]) == 0
    assert calls == []
    assert "SMTP is not configured" in capsys.readouterr().out


def test_with_smtp_it_runs_the_mail_worker(monkeypatch):
    monkeypatch.setenv("CVEWATCHER_NOTIFY_EMAIL_HOST", "smtp.example.com")
    monkeypatch.setenv("CVEWATCHER_NOTIFY_EMAIL_FROM", "cvewatcher@example.com")
    calls = _record_main(monkeypatch)
    assert mailworker.run(["--concurrency", "2"]) == 0
    assert calls == [["mail", "worker", "--poll-interval", "2", "--concurrency", "2"]]


def test_the_job_worker_polls_every_two_seconds():
    assert worker._arguments([]).poll_interval == 2.0
