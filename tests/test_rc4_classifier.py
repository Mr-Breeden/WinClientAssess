"""Regression: serialized Boolean/placeholder syntax is not credential evidence."""
import pytest
from utils.credential_classifier import credential_field
from modules.secrets_review import _plain_candidates

@pytest.mark.parametrize("value", [r"true,\n", r"false,\r\n", r"null,\t", r"undefined,\n", r"****,\n", r"[hidden],\n", r"0x%x,\n"])
def test_escaped_placeholders(value):
    assert not credential_field("password", value)
    assert not list(_plain_candidates("password: " + value, format_hint="pe"))

def test_credible_escaped_value_remains():
    assert credential_field("password", r"ExampleComplexValue9!\n")
