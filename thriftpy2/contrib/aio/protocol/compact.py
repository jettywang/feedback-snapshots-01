from __future__ import annotations

from struct import unpack
from typing import TYPE_CHECKING, Any, cast

from thriftpy2.protocol.exc import TProtocolException
from thriftpy2.thrift import TException, TPayload, TType
from thriftpy2.protocol.compact import (
    from_zig_zag,
    CompactType,
    _TCompactProtocolBase,
    _annotate_decode_error,
)

from .base import TAsyncProtocolBase

if TYPE_CHECKING:
    from ..transport.base import TAsyncTransportBase

BIN_TYPES = (TType.STRING, TType.BINARY)


async def read_varint(trans: TAsyncTransportBase) -> int:
    result = 0
    shift = 0

    while True:
        x = await trans.read(1)
        if not x:
            raise TException("End of file reading from transport")
        byte = ord(x)
        result |= (byte & 0x7f) << shift
        if byte >> 7 == 0:
            return result
        shift += 7


class TAsyncCompactProtocol(_TCompactProtocolBase, TAsyncProtocolBase):
    """Compact implementation of the Thrift protocol driver."""

    def __init__(self, trans: TAsyncTransportBase,
                 decode_response: bool = True,
                 strict_decode: bool = False) -> None:
        TAsyncProtocolBase.__init__(self, trans)
        self._init_state(decode_response, strict_decode)

    async def _read_size(self) -> int:
        result = await read_varint(self.trans)
        if result < 0:
            raise TException("Length < 0")
        return result

    async def read_message_begin(self) -> tuple[str, int, int]:
        # Every message starts its first struct at field id zero; clear any
        # state a cancelled or failed previous read may have left behind.
        self._reset_read_state()
        proto_id = await self._read_ubyte()
        if proto_id != self.PROTOCOL_ID:
            raise TProtocolException(
                TProtocolException.BAD_VERSION,
                f'Bad protocol id in the message: {proto_id}')

        ver_type = await self._read_ubyte()
        type = (ver_type >> self.TYPE_SHIFT_AMOUNT) & self.TYPE_BITS
        version = ver_type & self.VERSION_MASK
        if version != self.VERSION:
            raise TProtocolException(
                TProtocolException.BAD_VERSION,
                f'Bad version: {version} (expect {self.VERSION})')
        seqid = await read_varint(self.trans)
        name = cast(str, await self._read_string())
        return name, type, seqid

    async def read_message_end(self) -> None:  # TAsyncClient expects coroutine
        assert len(self._structs) == 0

    async def _read_field_begin(self) -> tuple[None, int, int]:
        type = await self._read_ubyte()
        if type & 0x0f == TType.STOP:
            return None, 0, 0

        delta = type >> 4
        if delta == 0:
            fid = from_zig_zag(await read_varint(self.trans))
        else:
            fid = self._last_fid + delta
        self._last_fid = fid

        type = type & 0x0f
        if type == CompactType.TRUE:
            self._bool_value = True
        elif type == CompactType.FALSE:
            self._bool_value = False

        return None, self._get_ttype(type), fid

    async def _read_map_begin(self) -> tuple[int, int, int]:
        size = await self._read_size()
        types = 0
        if size > 0:
            types = await self._read_ubyte()
        vtype = self._get_ttype(types)
        ktype = self._get_ttype(types >> 4)
        return ktype, vtype, size

    async def _read_collection_begin(self) -> tuple[int, int]:
        size_type = await self._read_ubyte()
        size = size_type >> 4
        type = self._get_ttype(size_type)
        if size == 15:
            size = await self._read_size()
        return type, size

    async def _read_byte(self) -> int:
        data = await self.trans.read(1)
        if len(data) != 1:
            raise TException("End of file reading from transport")
        value = data[0]
        return value - 256 if value > 127 else value

    async def _read_ubyte(self) -> int:
        data = await self.trans.read(1)
        if len(data) != 1:
            raise TException("End of file reading from transport")
        return data[0]

    async def _read_int(self) -> int:
        return from_zig_zag(await read_varint(self.trans))

    async def _read_double(self) -> float:
        buff = await self.trans.read(8)
        if len(buff) != 8:
            raise TException("End of file reading from transport")
        val, = unpack('<d', buff)
        return val

    async def _read_binary(self) -> bytes:
        length = await self._read_size()
        data = await self.trans.read(length)
        if len(data) != length:
            raise TException(
                "End of file reading from transport: "
                f"needed {length} byte(s), got {len(data)}")
        return data

    async def _read_string(self) -> str | bytes:
        length = await self._read_size()
        byte_payload = await self.trans.read(length)
        if len(byte_payload) != length:
            raise TException(
                "End of file reading from transport: "
                f"needed {length} byte(s), got {len(byte_payload)}")

        if self.decode_response:
            try:
                byte_payload = byte_payload.decode('utf-8')
            except UnicodeDecodeError:
                if self.strict_decode:
                    raise
        return byte_payload

    async def _read_bool(self) -> bool:
        if self._bool_value is not None:
            result = self._bool_value
            self._bool_value = None
            return result
        return (await self._read_byte()) == CompactType.TRUE

    async def read_struct(self, obj: TPayload) -> None:
        """Read one struct without publishing a partial result.

        Mirrors the synchronous implementation: values are collected first,
        a failure resets the field/struct state and leaves ``obj`` untouched,
        and the diagnostic points at the innermost incomplete struct.
        """
        self._read_struct_begin()
        values = {}
        try:
            while True:
                fname, ftype, fid = await self._read_field_begin()
                if ftype == TType.STOP:
                    break

                try:
                    field = obj.thrift_spec[fid]
                except (KeyError, IndexError, TypeError):
                    field = None
                if field is None:
                    await self.skip(ftype)
                    continue

                if ftype == field[0] or (
                        ftype in BIN_TYPES and field[0] in BIN_TYPES):
                    # Hand-written payloads may use the historical 3-tuple
                    # form; index 2 then holds the required flag.
                    fspec = field[2]
                    try:
                        values[field[1]] = await self._read_val(
                            field[0], fspec)
                    except Exception as exc:
                        _annotate_decode_error(
                            exc, obj.__class__.__name__, fid, field[1])
                        raise
                else:
                    await self.skip(ftype)
                self._read_field_end()
            self._read_struct_end()
        except Exception as exc:
            _annotate_decode_error(exc, obj.__class__.__name__)
            self._reset_read_state()
            raise

        obj.__dict__.update(values)

    async def _read_val(self, ttype: int, spec: Any = None) -> Any:
        if ttype == TType.BOOL:
            return await self._read_bool()

        elif ttype == TType.BYTE:
            return await self._read_byte()

        elif ttype in (TType.I16, TType.I32, TType.I64):
            return await self._read_int()

        elif ttype == TType.DOUBLE:
            return await self._read_double()

        elif ttype == TType.BINARY:
            return await self._read_binary()

        elif ttype == TType.STRING:
            return await self._read_string()

        elif ttype in (TType.LIST, TType.SET):
            if isinstance(spec, tuple):
                v_type, v_spec = spec[0], spec[1]
            else:
                v_type, v_spec = spec, None
            result = []
            r_type, sz = await self._read_collection_begin()
            if r_type != v_type and not (
                    r_type in BIN_TYPES and v_type in BIN_TYPES):
                for _ in range(sz):
                    await self.skip(r_type)
                self._read_collection_end()
                return []

            for i in range(sz):
                result.append(await self._read_val(v_type, v_spec))

            self._read_collection_end()
            return result

        elif ttype == TType.MAP:
            if isinstance(spec[0], int):
                k_type = spec[0]
                k_spec = None
            else:
                k_type, k_spec = spec[0]

            if isinstance(spec[1], int):
                v_type = spec[1]
                v_spec = None
            else:
                v_type, v_spec = spec[1]

            result = {}
            sk_type, sv_type, sz = await self._read_map_begin()
            k_mismatch = sk_type != k_type and not (
                sk_type in BIN_TYPES and k_type in BIN_TYPES)
            v_mismatch = sv_type != v_type and not (
                sv_type in BIN_TYPES and v_type in BIN_TYPES)
            if k_mismatch or v_mismatch:
                for _ in range(sz):
                    await self.skip(sk_type)
                    await self.skip(sv_type)
                self._read_collection_end()
                return {}

            for i in range(sz):
                k_val = await self._read_val(k_type, k_spec)
                v_val = await self._read_val(v_type, v_spec)
                result[k_val] = v_val
            self._read_collection_end()
            return result

        elif ttype == TType.STRUCT:
            obj = spec()
            await self.read_struct(obj)
            return obj

    async def skip(self, ttype: int) -> None:
        if ttype == TType.STOP:
            raise TProtocolException(
                TProtocolException.INVALID_DATA,
                "Cannot skip STOP as a Thrift value")

        elif ttype == TType.BOOL:
            await self._read_bool()

        elif ttype == TType.BYTE:
            await self._read_byte()

        elif ttype in (TType.I16, TType.I32, TType.I64):
            from_zig_zag(await read_varint(self.trans))

        elif ttype == TType.DOUBLE:
            await self._read_double()

        elif ttype == TType.BINARY:
            await self._read_binary()

        elif ttype == TType.STRING:
            await self._read_string()

        elif ttype == TType.STRUCT:
            self._read_struct_begin()
            try:
                while True:
                    name, ttype, id = await self._read_field_begin()
                    if ttype == TType.STOP:
                        break
                    await self.skip(ttype)
                    self._read_field_end()
                self._read_struct_end()
            except Exception:
                self._reset_read_state()
                raise

        elif ttype == TType.MAP:
            ktype, vtype, size = await self._read_map_begin()
            for i in range(size):
                await self.skip(ktype)
                await self.skip(vtype)
            self._read_collection_end()

        elif ttype == TType.SET:
            etype, size = await self._read_collection_begin()
            for i in range(size):
                await self.skip(etype)
            self._read_collection_end()

        elif ttype == TType.LIST:
            etype, size = await self._read_collection_begin()
            for i in range(size):
                await self.skip(etype)
            self._read_collection_end()
        else:
            raise TProtocolException(
                TProtocolException.INVALID_DATA,
                f"Invalid type {ttype} while skipping a Thrift value")


class TAsyncCompactProtocolFactory:
    def __init__(self, decode_response: bool = True,
                 strict_decode: bool = False) -> None:
        self.decode_response = decode_response
        self.strict_decode = strict_decode

    def get_protocol(
        self, trans: TAsyncTransportBase
    ) -> TAsyncCompactProtocol:
        return TAsyncCompactProtocol(
            trans,
            decode_response=self.decode_response,
            strict_decode=self.strict_decode,
        )
