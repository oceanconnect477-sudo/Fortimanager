from app.engine import classify_run_status
from app.utils import Status


def test_classify_run_status():
    results = [
        {"status": Status.SUCCESS},
        {"status": Status.FAILED},
        {"status": Status.BLOCKED},
        {"status": Status.POSTPONED},
        {"status": Status.SUCCESS},
    ]
    totals = classify_run_status(results)
    assert totals[Status.SUCCESS] == 2
    assert totals[Status.FAILED] == 1
    assert totals[Status.BLOCKED] == 1
    assert totals[Status.POSTPONED] == 1
