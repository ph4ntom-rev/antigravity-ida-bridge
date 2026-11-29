"""Offline integer/byte/float conversion contract (core/int_convert.py)."""
import json

import pytest

from core.int_convert import MAX_VALUES, convert_one, convert_values


def test_hex_and_decimal_inputs_agree():
    by_hex = convert_one("0x7fffffff")
    by_dec = convert_one(2147483647)
    by_str = convert_one("2147483647")
    for record in (by_hex, by_dec, by_str):
        assert record["kind"] == "int"
        assert record["width_bytes"] == 4
        assert record["hex"] == "0x7fffffff"
        assert record["unsigned_dec"] == 2147483647
        assert record["signed_32"] == 2147483647
        assert record["le_bytes_hex"] == "ff ff ff 7f"
        assert record["be_bytes_hex"] == "7f ff ff ff"


@pytest.mark.parametrize("raw,expected", [
    ("0b101", 5), ("0o17", 15), ("DEADh", 0xDEAD), ("1_000", 1000), ("+0x10", 16),
])
def test_alternative_integer_syntaxes(raw, expected):
    assert convert_one(raw)["unsigned_dec"] == expected


def test_unprefixed_hex_with_letters_is_flagged_as_assumed():
    record = convert_one("deadbeef")
    assert record["unsigned_dec"] == 0xDEADBEEF
    assert "hex" in record["assumed"]


def test_negative_twos_complement_default_and_forced_width():
    minus_one = convert_one("-1")
    assert minus_one["width_bytes"] == 8
    assert minus_one["hex"] == "0xffffffffffffffff"
    assert minus_one["signed_8"] == minus_one["signed_32"] == minus_one["signed_64"] == -1

    forced = convert_one(-1, size=4)
    assert forced["hex"] == "0xffffffff"
    assert forced["unsigned_dec"] == 0xFFFFFFFF
    assert forced["signed_32"] == -1
    assert forced["signed_64"] == 0xFFFFFFFF
    assert forced["le_bytes_hex"] == "ff ff ff ff"

    neg_hex = convert_one("-0x10")
    assert neg_hex["hex"] == "0xfffffffffffffff0"
    assert neg_hex["signed_8"] == -16 and neg_hex["signed_64"] == -16


def test_signed_32_and_64_boundaries():
    high_bit = convert_one("0x80000000")
    assert high_bit["width_bytes"] == 4
    assert high_bit["signed_32"] == -2147483648
    assert high_bit["signed_64"] == 2147483648
    top = convert_one("0x8000000000000000")
    assert top["width_bytes"] == 8 and top["signed_64"] == -(1 << 63)
    wide = convert_one(1 << 64)
    assert wide["width_bytes"] == 16 and wide["signed_128"] == 1 << 64
    very_negative = convert_one(-(1 << 63) - 1)
    assert very_negative["width_bytes"] == 16 and very_negative["signed_128"] == -(1 << 63) - 1


def test_size_forcing_little_and_big_endian():
    record = convert_one(0x1234, size=8)
    assert record["width_bytes"] == 8
    assert record["le_bytes_hex"] == "34 12 00 00 00 00 00 00"
    assert record["be_bytes_hex"] == "00 00 00 00 00 00 12 34"
    assert record["binary"] == "0b" + format(0x1234, "064b")


@pytest.mark.parametrize("raw,size,message", [
    (0x1234, 1, "does not fit"),
    (-129, 1, "does not fit"),
    (1 << 128, None, "exceeds"),
    (-(1 << 127) - 1, None, "below"),
    (1, 3, "size must be one of"),
])
def test_overflow_and_invalid_size_errors(raw, size, message):
    with pytest.raises(ValueError, match=message):
        convert_one(raw, size=size)


def test_byte_string_inputs_are_little_endian_memory():
    spaced = convert_one("de ad be ef")
    assert spaced["kind"] == "bytes"
    assert spaced["width_bytes"] == 4
    assert spaced["hex"] == "0xefbeadde"
    assert spaced["memory_bytes_hex"] == "de ad be ef"
    assert spaced["le_bytes_hex"] == "de ad be ef"
    assert spaced["big_endian_value"] == {"hex": "0xdeadbeef", "unsigned_dec": 0xDEADBEEF}

    escaped = convert_one("\\xde\\xad")
    assert escaped["kind"] == "bytes" and escaped["hex"] == "0xadde" and escaped["width_bytes"] == 2

    padded = convert_one("01:02:03")
    assert padded["width_bytes"] == 4 and padded["hex"] == "0x30201"

    with pytest.raises(ValueError, match="At most 16 bytes"):
        convert_one(" ".join(["00"] * 17))


def test_float_inputs_and_bit_patterns():
    record = convert_one("1.5")
    assert record["kind"] == "float"
    assert record["value"] == 1.5
    assert record["float32_hex"] == "0x3fc00000"
    assert record["float64_hex"] == "0x3ff8000000000000"
    assert record["float32_le_bytes_hex"] == "00 00 c0 3f"
    assert record["truncated_int"] == 1
    assert convert_one(-2.0)["float32_hex"] == "0xc0000000"


@pytest.mark.parametrize("raw,value,f32", [
    ("nan", "nan", "0x7fc00000"), ("inf", "inf", "0x7f800000"), ("-inf", "-inf", "0xff800000"),
    (float("inf"), "inf", "0x7f800000"),
])
def test_non_finite_floats_serialize_as_strings(raw, value, f32):
    record = convert_one(raw)
    assert record["value"] == value
    assert record["float32_hex"] == f32
    assert record["truncated_int"] is None
    json.dumps(record, allow_nan=False)


def test_float_too_large_for_float32_saturates_to_infinity():
    record = convert_one(1e300)
    assert record["float32_hex"] == "0x7f800000"
    assert record["float32_roundtrip"] == "inf"
    assert record["value"] == 1e300


def test_integer_reinterpretation_as_float_never_emits_nan_literals():
    one = convert_one("0x3f800000")
    assert one["float32"] == 1.0
    nan_bits = convert_one("0xffffffff")
    assert nan_bits["float32"] == "nan"
    json.dumps(convert_values(["0x7f800000", "0xffffffff", "0x7ff8000000000000"]), allow_nan=False)


def test_convert_values_accepts_json_array_string_and_isolates_errors():
    result = convert_values('[16, "0x10", "not-a-number", true]')
    assert result["count"] == 4
    assert result["errors"] == 2
    assert result["results"][0]["hex"] == result["results"][1]["hex"] == "0x10"
    assert "error" in result["results"][2] and result["results"][2]["input"] == "not-a-number"
    assert "Booleans" in result["results"][3]["error"]
    json.dumps(result, allow_nan=False)


def test_convert_values_single_value_size_zero_and_list_size():
    single = convert_values("0x10", size=0)
    assert single["count"] == 1 and single["results"][0]["width_bytes"] == 1
    sized = convert_values([1, 2], size=2)
    assert [r["le_bytes_hex"] for r in sized["results"]] == ["01 00", "02 00"]


def test_convert_values_caps_and_bad_json():
    assert convert_values(list(range(MAX_VALUES)))["count"] == MAX_VALUES
    with pytest.raises(ValueError, match="1 to 256"):
        convert_values(list(range(MAX_VALUES + 1)))
    with pytest.raises(ValueError, match="1 to 256"):
        convert_values([])
    with pytest.raises(ValueError, match="JSON array"):
        convert_values("[1,")


def test_unparseable_and_unsupported_inputs_are_per_item_errors():
    result = convert_values(["", "x" * 600, "12zz", None])
    assert result["errors"] == 4
    assert all("error" in item for item in result["results"])
