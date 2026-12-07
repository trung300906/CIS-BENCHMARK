"""One pytest case per CIS checklist control, executed against the AWS lab."""
import pytest

import evaluate as ev


def test_cis_control(cis_control, cis_audit):
    variables, execute, results = cis_audit
    result = ev.run_control(cis_control, variables, execute)
    results.append(result)
    if result.status == ev.NA:
        pytest.skip(f"{result.id}: {result.reason}")
    assert result.status == ev.PASS, f"{result.id}: {result.status}: {result.reason}"
