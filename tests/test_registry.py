"""Keeps the error registry honest: every code parses, none is retryable, and each has a raise site."""

import pathlib

from bakobo.errors import ErrorCode

from demo_ca import errors

SOURCE = pathlib.Path(errors.__file__).parent


def registry():
    return {name: value for name, value in vars(errors).items() if isinstance(value, ErrorCode)}


def test_every_code_is_final():
    for name, code in registry().items():
        assert code.code.endswith(".f"), name


def test_codes_are_unique_and_carry_the_ca_subdescriptor():
    codes = [c.code for c in registry().values()]
    assert len(codes) == len(set(codes))
    assert all(".ca." in c for c in codes)


def test_every_code_is_raised_somewhere():
    shipped = "".join(p.read_text() for p in SOURCE.glob("*.py") if p.name != "errors.py")
    for name in registry():
        assert f"errors.{name}(" in shipped, f"{name} is declared and never raised"
