"""Fixtures the suite shares."""

import contextlib

import pytest


@pytest.fixture
def raises_code():
    """Assert on the error *code* rather than the class.

    There is one exception type across Bakobo -- callers branch on the code, exactly or by prefix,
    and never on the class -- so a test that asserted on the type would be asserting nothing.
    """
    from bakobo.errors import BakoboError

    @contextlib.contextmanager
    def expecting(code):
        with pytest.raises(BakoboError) as caught:
            yield caught
        assert caught.value.code == code.code, f"expected {code.code}, got {caught.value.code}"

    return expecting
