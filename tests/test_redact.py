import pytest

from thornlatch.redact import is_reference_only, looks_like_literal_secret, mask


@pytest.mark.parametrize("value", ["${TOKEN}", "$TOKEN", "Bearer ${API_TOKEN}", "${env:KEY}", "${input:github-token}"])
def test_references_are_the_safe_way_and_never_flagged(value):
    assert is_reference_only(value)
    assert not looks_like_literal_secret("API_TOKEN", value)


@pytest.mark.parametrize("value", ["<your-token>", "your-api-key-here", "xxxxxxxx", "changeme", "..."])
def test_placeholders_are_not_flagged(value):
    assert not looks_like_literal_secret("API_TOKEN", value)


def test_a_literal_value_under_a_secret_sounding_key_is_flagged():
    assert looks_like_literal_secret("GITHUB_TOKEN", "abcdefgh12345678")
    assert looks_like_literal_secret("Authorization", "Bearer abcdefgh12345678")


def test_a_known_token_shape_is_flagged_whatever_the_key_is_called():
    shaped = "gh" + "p_" + "A" * 36  # assembled so this file holds no token-shaped string
    assert looks_like_literal_secret("SOMETHING_INNOCENT", shaped)


def test_ordinary_settings_are_left_alone():
    assert not looks_like_literal_secret("NODE_ENV", "production")
    assert not looks_like_literal_secret("CODEX_HOME", "/Users/x/.codex")
    assert not looks_like_literal_secret("PASSWORD", "short")  # too short to be a real credential


def test_mask_never_reveals_more_than_a_hint():
    secret = "sk-" + "Z" * 40
    out = mask(secret)
    assert secret not in out and "Z" * 5 not in out
    assert "43 characters" in out


def test_mask_hides_short_values_entirely_and_skips_the_scheme_word():
    assert "abc" not in mask("abcdefg")
    assert "Bea" not in mask("Bearer " + "Q" * 30)
