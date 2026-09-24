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


# --- keys and times the profile rows share ---

import datetime

from cryptography.hazmat.primitives.asymmetric import ec

# Fixed, because a certificate whose validity window moves with the clock makes a failing test
# unreproducible tomorrow.
T0 = datetime.datetime(2026, 10, 1, tzinfo=datetime.UTC)


@pytest.fixture
def iaca_key():
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
def sdjwt_root_key():
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
def aid_key():
    """Stands in for the reissuer AID's P-256 key. Only its public half ever reaches the CA."""
    return ec.generate_private_key(ec.SECP256R1())


@pytest.fixture
def iaca(iaca_key):
    from demo_ca import profiles

    return profiles.iaca_root(key=iaca_key, not_before=T0), iaca_key


@pytest.fixture
def sdjwt_root(sdjwt_root_key):
    from demo_ca import profiles

    return profiles.sdjwt_root(key=sdjwt_root_key, not_before=T0), sdjwt_root_key
