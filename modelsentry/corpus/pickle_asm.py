"""A minimal pickle opcode assembler for building corpus samples byte by byte.

Malicious corpus pickles are assembled here instead of being produced with
``pickle.dumps`` on objects with a malicious ``__reduce__``. Assembling gives exact
control over the opcode sequence (needed for obfuscation techniques such as memo
indirection before ``STACK_GLOBAL``), produces identical bytes on every platform
(``pickle.dumps(os.system)`` would emit ``posix`` or ``nt`` depending on the host) and
never requires importing the dangerous callables at all.

Opcode bytes and protocol requirements follow CPython's ``Lib/pickletools.py``
(checked against CPython 3.12). The assembler only *writes* bytes; it has no way to
load or execute a pickle.
"""

import struct
from typing import Self

from modelsentry.corpus.errors import PickleAssemblyError

type PickleValue = str | int | bool | bytes | list[PickleValue] | tuple[PickleValue, ...] | None

HIGHEST_PROTOCOL = 5
_TUPLE_N_OPCODES = {0: b")", 1: b"\x85", 2: b"\x86", 3: b"\x87"}
_INT32_MIN = -(2**31)
_INT32_MAX = 2**31 - 1
_ONE_BYTE = 256
# First protocol that supports each opcode family (CPython Lib/pickletools.py).
_PROTO_BINARY = 1  # BINPUT/BINGET/BININT/EMPTY_LIST ...
_PROTO_2 = 2  # PROTO, NEWTRUE/NEWFALSE, TUPLE1-3
_PROTO_3 = 3  # BINBYTES
_PROTO_4 = 4  # STACK_GLOBAL, MEMOIZE, SHORT_BINUNICODE


class PickleAssembler:
    r"""Append pickle opcodes for one protocol and return the finished stream.

    Methods return ``self`` so a pickle can be written as a readable chain.

    Args:
        protocol: Pickle protocol (0-5). Protocols >= 2 start with a ``PROTO`` opcode.

    Raises:
        PickleAssemblyError: If ``protocol`` is out of range.

    Example:
        >>> asm = PickleAssembler(2)
        >>> asm.global_("os", "system").value(("touch modelsentry_canary",)).reduce().stop()
        b'\x80\x02cos\nsystem\nX\x18\x00\x00\x00touch modelsentry_canary\x85R.'
    """

    def __init__(self, protocol: int) -> None:
        """Start a new stream; protocols >= 2 begin with a ``PROTO`` opcode."""
        if not 0 <= protocol <= HIGHEST_PROTOCOL:
            msg = f"pickle protocol must be between 0 and {HIGHEST_PROTOCOL}, got {protocol}"
            raise PickleAssemblyError(msg)
        self._protocol = protocol
        self._buf = bytearray()
        self._next_memo = 0
        if protocol >= _PROTO_2:
            self._buf += b"\x80" + bytes([protocol])

    @property
    def protocol(self) -> int:
        """The pickle protocol this assembler writes."""
        return self._protocol

    def mark(self) -> Self:
        """Push a MARK onto the stack."""
        return self._emit(b"(")

    def pop(self) -> Self:
        """Discard the top stack item."""
        return self._emit(b"0")

    def reduce(self) -> Self:
        """Call ``callable(*args)`` with the two top stack items (REDUCE)."""
        return self._emit(b"R")

    def binpersid(self) -> Self:
        """Replace the top stack item with its persistent-ID object (BINPERSID)."""
        self._require(_PROTO_BINARY, "BINPERSID")
        return self._emit(b"Q")

    def setitems(self) -> Self:
        """Add key/value pairs above the last MARK to the dict below it (SETITEMS)."""
        self._require(_PROTO_BINARY, "SETITEMS")
        return self._emit(b"u")

    def empty_dict(self) -> Self:
        """Push an empty dict (EMPTY_DICT, or MARK + DICT in protocol 0)."""
        if self._protocol == 0:
            return self.mark()._emit(b"d")
        return self._emit(b"}")

    def tuple_from_mark(self) -> Self:
        """Build a tuple from every item above the last MARK (TUPLE)."""
        return self._emit(b"t")

    def stack_global(self) -> Self:
        """Resolve ``module.name`` from the two top string items (STACK_GLOBAL)."""
        self._require(_PROTO_4, "STACK_GLOBAL")
        return self._emit(b"\x93")

    def global_(self, module: str, name: str) -> Self:
        """Push the global ``module.name``.

        Protocols below 4 use the text ``GLOBAL`` opcode; protocol 4+ pushes both
        strings and uses ``STACK_GLOBAL``, as CPython's pickler does.
        """
        if self._protocol >= _PROTO_4:
            return self.str_(module).str_(name).stack_global()
        line = f"c{module}\n{name}\n".encode("ascii")
        return self._emit(line)

    def put(self) -> int:
        """Store the top stack item in the memo and return its memo index."""
        index = self._next_memo
        self._next_memo += 1
        if self._protocol >= _PROTO_4:
            self._emit(b"\x94")
        elif self._protocol >= _PROTO_BINARY and index < _ONE_BYTE:
            self._emit(b"q" + bytes([index]))
        elif self._protocol >= _PROTO_BINARY:
            self._emit(b"r" + struct.pack("<I", index))
        else:
            self._emit(f"p{index}\n".encode("ascii"))
        return index

    def get(self, index: int) -> Self:
        """Push the memo item stored at ``index``."""
        if not 0 <= index < self._next_memo:
            msg = f"memo index {index} has not been stored"
            raise PickleAssemblyError(msg)
        if self._protocol == 0:
            return self._emit(f"g{index}\n".encode("ascii"))
        if index < _ONE_BYTE:
            return self._emit(b"h" + bytes([index]))
        return self._emit(b"j" + struct.pack("<I", index))

    def value(self, value: PickleValue) -> Self:
        """Push a plain value (str, int, bool, bytes, None, list or tuple)."""
        if isinstance(value, list):
            return self._list(value)
        if isinstance(value, tuple):
            return self._tuple(value)
        return self._scalar(value)

    def str_(self, text: str) -> Self:
        """Push a Unicode string using the most compact opcode for the protocol."""
        if self._protocol == 0:
            return self._emit(b"V" + text.encode("raw_unicode_escape") + b"\n")
        data = text.encode("utf-8")
        if self._protocol >= _PROTO_4 and len(data) < _ONE_BYTE:
            return self._emit(b"\x8c" + bytes([len(data)]) + data)
        return self._emit(b"X" + struct.pack("<I", len(data)) + data)

    def stop(self) -> bytes:
        """Terminate the stream with STOP and return the finished pickle bytes."""
        self._emit(b".")
        return bytes(self._buf)

    def _scalar(self, value: str | int | bytes | None) -> Self:
        match value:
            case bool():
                return self._bool(value)
            case int():
                return self._int(value)
            case str():
                return self.str_(value)
            case bytes():
                return self._bytes(value)
            case None:
                return self._emit(b"N")

    def _bool(self, flag: bool) -> Self:
        if self._protocol >= _PROTO_2:
            return self._emit(b"\x88" if flag else b"\x89")
        return self._emit(b"I01\n" if flag else b"I00\n")

    def _int(self, number: int) -> Self:
        if not _INT32_MIN <= number <= _INT32_MAX:
            msg = f"integer {number} is outside the supported 32-bit range"
            raise PickleAssemblyError(msg)
        if self._protocol == 0:
            return self._emit(f"I{number}\n".encode("ascii"))
        if 0 <= number < _ONE_BYTE:
            return self._emit(b"K" + bytes([number]))
        return self._emit(b"J" + struct.pack("<i", number))

    def _bytes(self, data: bytes) -> Self:
        self._require(_PROTO_3, "BINBYTES")
        if len(data) < _ONE_BYTE:
            return self._emit(b"C" + bytes([len(data)]) + data)
        return self._emit(b"B" + struct.pack("<I", len(data)) + data)

    def _list(self, items: list[PickleValue]) -> Self:
        if self._protocol == 0:
            self.mark()._emit(b"l")
            for item in items:
                self.value(item)._emit(b"a")
            return self
        self._emit(b"]")
        if items:
            self.mark()
            for item in items:
                self.value(item)
            self._emit(b"e")
        return self

    def _tuple(self, items: tuple[PickleValue, ...]) -> Self:
        if self._protocol >= _PROTO_2 and len(items) in _TUPLE_N_OPCODES:
            for item in items:
                self.value(item)
            return self._emit(_TUPLE_N_OPCODES[len(items)])
        if not items and self._protocol >= _PROTO_BINARY:
            return self._emit(b")")
        self.mark()
        for item in items:
            self.value(item)
        return self.tuple_from_mark()

    def _require(self, minimum: int, opcode: str) -> None:
        if self._protocol < minimum:
            msg = f"{opcode} needs pickle protocol {minimum}+, assembler uses {self._protocol}"
            raise PickleAssemblyError(msg)

    def _emit(self, data: bytes) -> Self:
        self._buf += data
        return self
