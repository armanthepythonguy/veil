"""The check-digit algorithms, tested against known-good and known-bad values.

These matter more than they look: every numeric PII detector is gated behind
one of them, so a bug here is either a silent leak or a flood of false
positives on ordinary numbers in source code.
"""
import pytest

from veil import checksums as ck


@pytest.mark.parametrize("value", ["4242424242424242", "5555555555554444", "378282246310005", "6011111111111117"])
def test_valid_cards(value):
    assert ck.credit_card(value)


@pytest.mark.parametrize("value", [
    "1234567890123456",       # fails Luhn
    "4444444444444444",       # single repeated digit: a placeholder
    "1111111111111",          # no real IIN prefix
    "12345678901234567890",   # too long
])
def test_invalid_cards(value):
    assert not ck.credit_card(value)


def test_luhn_is_separator_agnostic():
    assert ck.luhn("4242 4242 4242 4242") == ck.luhn("4242-4242-4242-4242") == ck.luhn("4242424242424242")


def test_verhoeff_and_aadhaar():
    assert ck.verhoeff("234567890124")
    assert ck.aadhaar("2345 6789 0124")
    assert not ck.aadhaar("2345 6789 0123")     # wrong check digit
    assert not ck.aadhaar("1234 5678 9012")     # Aadhaar never starts with 0 or 1
    assert not ck.aadhaar("2222 2222 2222")     # degenerate


def test_nhs_number():
    assert ck.nhs_number("943 476 1573")
    assert ck.nhs_number("4010232137")
    assert not ck.nhs_number("9434761574")
    assert not ck.nhs_number("0000000000")


def test_cpf_and_cnpj():
    assert ck.cpf("529.982.247-25")
    assert not ck.cpf("529.982.247-26")
    assert not ck.cpf("111.111.111-11")
    assert ck.cnpj("11.222.333/0001-81")
    assert not ck.cnpj("11.222.333/0001-82")


def test_iban_mod97():
    assert ck.iban("GB82 WEST 1234 5698 7654 32")
    assert ck.iban("DE89370400440532013000")
    assert not ck.iban("GB82 WEST 1234 5698 7654 33")
    assert not ck.iban("ZZ00 NOPE")


def test_aba_routing():
    assert ck.aba_routing("021000021")
    assert not ck.aba_routing("021000022")


def test_canada_sin():
    assert ck.canada_sin("134-567-890")
    assert not ck.canada_sin("134-567-891")
    assert not ck.canada_sin("046-300-189")   # SINs never start with 0


def test_uk_nino_structure():
    assert ck.uk_nino("AB123456C")
    assert not ck.uk_nino("QQ123456C")   # Q is not a valid prefix letter
    assert not ck.uk_nino("BG123456C")   # administratively excluded prefix
    assert not ck.uk_nino("AB123456E")   # suffix must be A-D


def test_india_pan_structure():
    assert ck.india_pan("ABCPD1234E")
    assert not ck.india_pan("ABCZD1234E")   # 4th char must encode a holder type
    assert not ck.india_pan("ABCP12345E")


def test_us_ssn_rules():
    assert ck.us_ssn("536-90-4213")
    assert not ck.us_ssn("000-90-4213")
    assert not ck.us_ssn("666-90-4213")
    assert not ck.us_ssn("900-90-4213")
    assert not ck.us_ssn("536-00-4213")
    assert not ck.us_ssn("536-90-0000")


def test_us_itin_rules():
    assert ck.us_itin("900-70-1234")
    assert ck.us_itin("900-50-1234")
    assert ck.us_itin("900-88-1234")
    assert not ck.us_itin("900-93-1234")  # 93 excluded
    assert not ck.us_itin("900-00-1234")
    assert not ck.us_itin("900-70-0000")
    assert not ck.us_itin("000-70-1234")


def test_us_ein_rules():
    assert ck.us_ein("12-3456789")
    assert ck.us_ein("95-1234567")
    assert not ck.us_ein("07-3456789")  # invalid prefix
    assert not ck.us_ein("00-1234567")
    assert not ck.us_ein("12-0000000")


def test_imei_luhn():
    assert ck.imei("490154203237518")
    assert ck.imei("356938035643809")
    assert not ck.imei("490154203237519")  # bad check digit
    assert not ck.imei("49015420323751")   # too short (14)
    assert not ck.imei("4901542032375188") # too long (16)
