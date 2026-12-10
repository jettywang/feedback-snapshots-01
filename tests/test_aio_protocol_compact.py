from io import BytesIO

import pytest

from thriftpy2.thrift import TType, TPayload
from thriftpy2.contrib.aio.protocol import compact
from thriftpy2.protocol.exc import TProtocolException
from test_aio_protocol_binary import AsyncBytesIO, TIntKeyMap, TStringKeyMap
from test_protocol_compact import INVALID_TYPE_CASES


class TItem(TPayload):
    thrift_spec = {
        1: (TType.I32, "id", False),
        2: (TType.LIST, "phones", (TType.STRING), False),
    }
    default_spec = [("id", None), ("phones", None)]


def gen_proto(bytearray=b''):
    b = AsyncBytesIO(BytesIO(bytearray))
    proto = compact.TAsyncCompactProtocol(b)
    return (b, proto)


@pytest.mark.asyncio
async def test_strict_decode():
    b, proto = gen_proto(b'\x0c\xe4\xbd\xa0\xe5\xa5\x00'
                         b'\xbd\xe4\xb8\x96\xe7\x95\x8c')
    proto.strict_decode = True

    with pytest.raises(UnicodeDecodeError):
        await proto._read_val(TType.STRING)


@pytest.mark.asyncio
async def test_read_struct_skips_map_with_mismatched_key_type():
    b = BytesIO()
    compact.TAsyncCompactProtocol(b).write_struct(
        TStringKeyMap(m={"abcd": 1, "efgh": 2}, x=5))
    _, proto = gen_proto(b.getvalue())
    obj = TIntKeyMap()
    await proto.read_struct(obj)
    assert obj == TIntKeyMap(m={}, x=5)


@pytest.mark.asyncio
async def test_read_struct_skips_list_with_mismatched_element_type():
    class TIntList(TPayload):
        thrift_spec = {
            1: (TType.LIST, "l", TType.I32, False),
            2: (TType.I32, "x", False),
        }
        default_spec = [("l", None), ("x", None)]

    class TStringList(TPayload):
        thrift_spec = {
            1: (TType.LIST, "l", TType.STRING, False),
            2: (TType.I32, "x", False),
        }
        default_spec = [("l", None), ("x", None)]

    b = BytesIO()
    compact.TAsyncCompactProtocol(b).write_struct(
        TStringList(l=["ab", "cd"], x=99))
    _, proto = gen_proto(b.getvalue())
    obj = TIntList()
    await proto.read_struct(obj)
    assert obj == TIntList(l=[], x=99)


@pytest.mark.parametrize("data", list(INVALID_TYPE_CASES.values()),
                         ids=list(INVALID_TYPE_CASES))
@pytest.mark.asyncio
async def test_read_struct_rejects_invalid_type(data):
    _, proto = gen_proto(data)
    with pytest.raises(TProtocolException) as exc:
        await proto.read_struct(TItem())
    assert exc.value.type == TProtocolException.INVALID_DATA


@pytest.mark.parametrize("ttype", [TType.STOP, 5])
@pytest.mark.asyncio
async def test_skip_rejects_invalid_type(ttype):
    _, proto = gen_proto()
    with pytest.raises(TProtocolException) as exc:
        await proto.skip(ttype)
    assert exc.value.type == TProtocolException.INVALID_DATA


class TChild(TPayload):
    thrift_spec = {
        1: (TType.I32, "a", False),
        2: (TType.STRING, "b", False),
        3: (TType.I32, "c", False),
    }
    default_spec = [("a", None), ("b", None), ("c", None)]


class TParent(TPayload):
    thrift_spec = {
        1: (TType.I32, "x", False),
        2: (TType.STRUCT, "child", TChild, False),
        3: (TType.I32, "y", False),
    }
    default_spec = [("x", None), ("child", None), ("y", None)]


class TParentNoChild(TPayload):
    thrift_spec = {
        1: (TType.I32, "x", False),
        3: (TType.I32, "y", False),
    }
    default_spec = [("x", None), ("y", None)]


def encode_struct(obj):
    buffer = BytesIO()
    compact.TAsyncCompactProtocol(buffer).write_struct(obj)
    return buffer.getvalue()


@pytest.mark.asyncio
async def test_async_skips_complete_unknown_struct():
    data = encode_struct(TParent(x=1, child=TChild(a=2, b="hi", c=3), y=4))

    _, full_proto = gen_proto(data)
    full = TParent()
    await full_proto.read_struct(full)

    _, partial_proto = gen_proto(data)
    partial = TParentNoChild()
    await partial_proto.read_struct(partial)

    assert partial == TParentNoChild(x=1, y=4)
    assert partial_proto.trans.b.tell() == len(data)


@pytest.mark.asyncio
async def test_async_truncated_nested_struct_leaves_object_and_state_clean():
    truncated = bytes.fromhex("1502" "1c" "1504" "1802" "6869" "150800")
    _, proto = gen_proto(truncated)

    partial = TParentNoChild(x=99, y=99)
    with pytest.raises(Exception) as exc:
        await proto.read_struct(partial)

    assert partial == TParentNoChild(x=99, y=99)
    assert proto._last_fid == 0
    assert proto._structs == []
    assert getattr(exc.value, "struct_name", None) in ("TParentNoChild",
                                                       "TChild")


@pytest.mark.asyncio
async def test_async_independent_record_readable_after_truncated_one():
    truncated = bytes.fromhex("1502" "1c" "1504" "1802" "6869" "150800")
    good = encode_struct(TParent(x=11, child=TChild(a=22, b="yo", c=33), y=44))

    _, bad_proto = gen_proto(truncated)
    with pytest.raises(Exception):
        await bad_proto.read_struct(TParentNoChild())

    _, proto = gen_proto(good)
    healthy = TParentNoChild()
    await proto.read_struct(healthy)
    assert healthy == TParentNoChild(x=11, y=44)


@pytest.mark.asyncio
async def test_async_subclass_of_empty_struct_still_reads_fields():
    class EmptyBase(TPayload):
        thrift_spec = {}
        default_spec = []

    class Derived(EmptyBase):
        thrift_spec = {
            1: (TType.I32, "a", False),
            3: (TType.I32, "c", False),
        }
        default_spec = [("a", None), ("c", None)]

    data = encode_struct(Derived(a=1, c=3))
    _, proto = gen_proto(data)
    obj = Derived()
    await proto.read_struct(obj)
    assert obj == Derived(a=1, c=3)


@pytest.mark.asyncio
async def test_async_short_string_payload_is_truncation():
    truncated = bytes.fromhex("1502" "1c" "1504" "1805" "6865" "150800")
    _, proto = gen_proto(truncated)
    parent = TParent()

    with pytest.raises(Exception) as exc:
        await proto.read_struct(parent)

    assert getattr(exc.value, "struct_name", None) == "TChild"
    assert parent == TParent()
    assert proto._last_fid == 0
    assert proto._structs == []
