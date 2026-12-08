"""Synthetic equivalents of the Huddle field-run false positives."""
import pytest
from modules.secrets_review import _plain_candidates
from utils.secret_indicator_viewer import _string_context

@pytest.mark.parametrize("text", [
    "Version Token: Shader version %s is not supported.",
    "Version Token: 0x%x indicates a vertex shader.",
    "Version Token: Pixel shader version ps_2_sw",
    "Invalid entry point token: 0x{0:8X}",
    "Invalid local signature token: 0x{0:X8}",
    "Invalid retry key secret: NULL.",
    "var DOMTokenListPrototype = classList",
    "cannotHaveUsernamePasswordPort: function () {",
    "includesCredentials: function () {",
    "getPassword: function () {",
    "setPassword: function (password) {",
    "accesskey: 'accessKey',",
    "password: true,",
    "this.credentials = input.credentials",
    r"this.credentials = input.credentials\n",
    "this.credentials = options.credentials || this.credentials",
    "connectionString='data source=local;Integrated Security=SSPI;'",
    "password=0x%x",
    "password=ox%x",
    "password=0x%08X",
])
def test_noncredential_context(text):
    assert list(_plain_candidates(text, format_hint="pe")) == []

@pytest.mark.parametrize("text", [
    "password=shader",
    "api_key=SampleCredential123",
    "client_secret=SampleSecret456",
    'Server=localhost;Password=SampleSecret456;',
])
def test_credible_credentials_preserved(text):
    assert list(_plain_candidates(text, format_hint="text"))

def test_viewer_does_not_fall_back_to_unrelated_value():
    _, value = _string_context(b"\x00Version Token: Shader version %s\x00", 9, "ASCII", "Named credential assignment")
    assert value == ""
    _, value = _string_context(b"\x00password=SampleSecret456\x00", 1, "ASCII", "Named credential assignment")
    assert value == "SampleSecret456"
