"""Static pickle analysis: walk opcodes and simulate the stack, never unpickle.

This is the detection core of milestone M1 (README section 6.1). The stream is
decoded with :func:`pickletools.genops`, which only parses opcodes and their
arguments. A small abstract machine replays the parts of the pickle virtual machine
that matter for security:

* **imports**: ``GLOBAL`` and ``INST`` (module and name in the opcode argument) and
  ``STACK_GLOBAL`` (module and name taken from the stack, so string pushes and the
  memo are simulated: a memo-fed ``STACK_GLOBAL`` resolves like a direct one);
* **calls**: ``REDUCE``, ``INST``, ``OBJ``, ``NEWOBJ`` and ``NEWOBJ_EX`` mark the
  imported callable as called (evidence that loading would invoke it);
* **dynamic resolution**: ``getattr(__import__('os'), 'system')`` and
  ``getattr(importlib.import_module('os'), 'system')`` are resolved to ``os.system``;
* **embedded pickles**: bytes passed to a non-allow-listed call are scanned
  recursively when they start with a pickle header (e.g. ``pickle.loads(b"...")``);
* **joblib arrays**: ``joblib.load`` reads raw NumPy array bytes (or a nested pickle
  for object arrays) straight from the file after the ``BUILD`` of a
  ``NumpyArrayWrapper``; the array size is computed from the wrapper's state and the
  bytes are skipped (or the nested pickle analysed) so the rest of the stream is
  still analysed (joblib 1.5 ``numpy_pickle.py``).

Every other opcode is handled generically from the stack effect that ``pickletools``
documents for it, so unusual but valid streams keep the stack consistent. Problems
in the stream itself become findings (malformed stream, extension opcodes, limits)
instead of exceptions. Opcode semantics follow CPython 3.12 ``Lib/pickle.py`` and
``Lib/pickletools.py``.
"""

import io
import math
import pickletools
import re
from collections.abc import Callable
from dataclasses import dataclass, field
from enum import Enum
from typing import IO, cast

from modelsentry.findings import Finding, Location, Severity
from modelsentry.models.errors import LimitExceededError, StreamReadError
from modelsentry.models.limits import ScanLimits
from modelsentry.models.policy import Classification, PicklePolicy, Verdict, python3_spellings
from modelsentry.models.sniff import Kind, sniff
from modelsentry.models.streams import BoundedReader
from modelsentry.rules import (
    FMT_MALFORMED_CONTAINER,
    PKL_ATTRIBUTE_TRAVERSAL,
    PKL_DANGEROUS_GLOBAL,
    PKL_EXTENSION_OPCODE,
    PKL_MALFORMED,
    PKL_UNKNOWN_GLOBAL,
    PKL_UNRESOLVED_GLOBAL,
    SCAN_LIMIT,
    Rule,
)

_IMPORTERS = frozenset(
    {("builtins", "__import__"), ("importlib", "import_module"), ("importlib", "__import__")}
)
_GETATTR = ("builtins", "getattr")
_GETATTR_ARGS = 2
_CONST_OPCODES = frozenset(
    {
        "STRING",
        "BINSTRING",
        "SHORT_BINSTRING",
        "UNICODE",
        "BINUNICODE",
        "SHORT_BINUNICODE",
        "BINUNICODE8",
        "BINBYTES",
        "SHORT_BINBYTES",
        "BINBYTES8",
        "BYTEARRAY8",
        "INT",
        "BININT",
        "BININT1",
        "BININT2",
        "LONG",
        "LONG1",
        "LONG4",
    }
)
_JOBLIB_WRAPPER = ("joblib.numpy_pickle", "NumpyArrayWrapper")
_NUMPY_DTYPE = ("numpy", "dtype")
_DTYPE_CODE = re.compile(r"[<>|=]?([a-zA-Z])(\d+)")
_UNICODE_WIDTH = 4  # numpy "U" dtypes store UCS-4 code points.
_SKIP_CHUNK = 1024 * 1024
_TUPLE_SIZES = {"EMPTY_TUPLE": 0, "TUPLE1": 1, "TUPLE2": 2, "TUPLE3": 3}
_NEXT_PICKLE_PEEK = 2


class _Marker(Enum):
    MARK = "mark"
    UNKNOWN = "unknown"


@dataclass(frozen=True, slots=True)
class _Const:
    value: str | bytes | int


@dataclass(frozen=True, slots=True)
class _GlobalRef:
    index: int


@dataclass(frozen=True, slots=True)
class _ModuleRef:
    module: str


@dataclass(frozen=True, slots=True)
class _Tuple:
    items: tuple["_Value", ...]


@dataclass(frozen=True, slots=True)
class _Instance:
    """Result of calling an imported global (``REDUCE``/``NEWOBJ``/...)."""

    index: int
    args: tuple["_Value", ...]


@dataclass(slots=True)
class _Dict:
    """A dict built by the stream; only string keys are tracked."""

    items: dict[str, "_Value"] = field(default_factory=dict)


type _Value = _Const | _GlobalRef | _ModuleRef | _Tuple | _Instance | _Dict | _Marker


class _MalformedError(Exception):
    """The stream is inconsistent where ``pickle.load`` itself would fail."""


@dataclass
class _Import:
    module: str
    name: str
    offset: int | None
    opcode: str
    classification: Classification
    via: str | None = None
    called_by: str | None = None

    @property
    def qualified(self) -> str:
        return f"{self.module}.{self.name}"


@dataclass(frozen=True, slots=True)
class StreamContext:
    """Where a stream comes from and how to analyse it.

    Attributes:
        path: The scanned file as given by the user.
        member: Inner stream description (see :class:`~modelsentry.findings.Location`).
        policy: Allow/deny policy for imports.
        limits: Resource limits.
        depth: Current nesting depth (containers and embedded pickles).
    """

    path: str
    member: str | None
    policy: PicklePolicy
    limits: ScanLimits
    depth: int = 0

    def nested(self, member: str) -> "StreamContext":
        """Context for a stream nested inside this one."""
        chain = f"{self.member} > {member}" if self.member else member
        return StreamContext(self.path, chain, self.policy, self.limits, self.depth + 1)

    def finding(
        self,
        rule: Rule,
        message: str,
        offset: int | None = None,
        *,
        severity: Severity | None = None,
        evidence: dict[str, str] | None = None,
        **details: str,
    ) -> Finding:
        """Build a finding located in this stream at ``offset``.

        ``severity`` overrides the rule's default for this occurrence. Evidence can be
        given as keywords or, for computed keys, as a mapping.
        """
        location = Location(self.path, self.member, offset)
        combined = {**(evidence or {}), **details}
        return Finding(rule.rule_id, severity or rule.severity, message, location, combined)


@dataclass
class _Machine:
    """Abstract pickle machine for one stream."""

    ctx: StreamContext
    reader: BoundedReader
    stack: list[_Value] = field(default_factory=list)
    memo: dict[int, _Value] = field(default_factory=dict)
    imports: list[_Import] = field(default_factory=list)
    findings: list[Finding] = field(default_factory=list)
    reached_stop: bool = False

    def run(self) -> None:
        # genops only needs read/readline/tell, which BoundedReader provides.
        opcodes = pickletools.genops(cast(IO[bytes], self.reader))
        for count, (opcode, arg, pos) in enumerate(opcodes, start=1):
            if count > self.ctx.limits.max_opcodes:
                msg = f"opcode limit of {self.ctx.limits.max_opcodes} reached"
                raise LimitExceededError(msg)
            handler = _HANDLERS.get(opcode.name)
            if opcode.name in _CONST_OPCODES:
                self.stack.append(_const(arg))
            elif handler is not None:
                handler(self, arg, pos)
            else:
                self._generic(opcode)
        self.reached_stop = True

    # Stack primitives -------------------------------------------------------------

    def _pop(self) -> _Value:
        if not self.stack:
            msg = "stack underflow"
            raise _MalformedError(msg)
        return self.stack.pop()

    def _pop_n(self, count: int) -> list[_Value]:
        items = [self._pop() for _ in range(count)]
        items.reverse()
        return items

    def _peek(self) -> _Value:
        if not self.stack:
            msg = "stack underflow"
            raise _MalformedError(msg)
        return self.stack[-1]

    def _pop_to_mark(self) -> list[_Value]:
        for index in range(len(self.stack) - 1, -1, -1):
            if self.stack[index] is _Marker.MARK:
                items = self.stack[index + 1 :]
                del self.stack[index:]
                return items
        msg = "no MARK on the stack"
        raise _MalformedError(msg)

    def _generic(self, opcode: pickletools.OpcodeInfo) -> None:
        before = opcode.stack_before
        if pickletools.markobject in before:
            self._pop_to_mark()
            self._pop_n(before.index(pickletools.markobject))
        else:
            self._pop_n(len(before))
        for item in opcode.stack_after:
            self.stack.append(_Marker.MARK if item is pickletools.markobject else _Marker.UNKNOWN)

    # Imports and calls ------------------------------------------------------------

    def _import(
        self, module: str, name: str, offset: int | None, opcode: str, via: str | None = None
    ) -> int:
        classification = self.ctx.policy.classify(module, name)
        self.imports.append(_Import(module, name, offset, opcode, classification, via))
        return len(self.imports) - 1

    def _call(self, func: _Value, args: _Value, opcode: str, offset: int | None) -> _Value:
        if not isinstance(func, _GlobalRef):
            return _Marker.UNKNOWN
        record = self.imports[func.index]
        if record.called_by is None:
            record.called_by = opcode
        items = args.items if isinstance(args, _Tuple) else ()
        if record.classification.verdict is not Verdict.ALLOW:
            self._scan_embedded(items, offset)
        resolved = self._resolve_dynamic(record, items, offset)
        return _Instance(func.index, items) if resolved is _Marker.UNKNOWN else resolved

    def _is(self, value: _Value, target: tuple[str, str]) -> bool:
        if not isinstance(value, _Instance):
            return False
        record = self.imports[value.index]
        return target in python3_spellings(record.module, record.name)

    def _resolve_dynamic(
        self, record: _Import, items: tuple[_Value, ...], offset: int | None
    ) -> _Value:
        """Follow ``__import__``/``import_module`` and ``getattr`` to a concrete global."""
        spellings = set(python3_spellings(record.module, record.name))
        first = items[0] if items else None
        if spellings & _IMPORTERS and isinstance(first, _Const) and isinstance(first.value, str):
            return _ModuleRef(first.value)
        if _GETATTR not in spellings or len(items) < _GETATTR_ARGS:
            return _Marker.UNKNOWN
        attribute = items[1]
        if not (isinstance(attribute, _Const) and isinstance(attribute.value, str)):
            return _Marker.UNKNOWN
        if isinstance(first, _ModuleRef):
            module = first.module
        elif isinstance(first, _GlobalRef):
            module = self.imports[first.index].qualified
        else:
            return _Marker.UNKNOWN
        return _GlobalRef(self._import(module, attribute.value, offset, "REDUCE", record.qualified))

    def _scan_embedded(self, items: tuple[_Value, ...], offset: int | None) -> None:
        for item in items:
            if (
                isinstance(item, _Const)
                and isinstance(item.value, bytes)
                and sniff(item.value[:_NEXT_PICKLE_PEEK]) is Kind.PICKLE
            ):
                self.findings.extend(scan_embedded_pickle(item.value, self.ctx, offset))

    # Opcode handlers --------------------------------------------------------------

    def op_global(self, arg: object, pos: int | None) -> None:
        module, _, name = str(arg).partition(" ")
        self.stack.append(_GlobalRef(self._import(module, name, pos, "GLOBAL")))

    def op_inst(self, arg: object, pos: int | None) -> None:
        module, _, name = str(arg).partition(" ")
        self._pop_to_mark()
        index = self._import(module, name, pos, "INST")
        self.imports[index].called_by = "INST"
        self.stack.append(_Marker.UNKNOWN)

    def op_stack_global(self, _arg: object, pos: int | None) -> None:
        name, module = self._pop(), self._pop()
        if (
            isinstance(module, _Const)
            and isinstance(name, _Const)
            and isinstance(module.value, str)
            and isinstance(name.value, str)
        ):
            index = self._import(module.value, name.value, pos, "STACK_GLOBAL")
            self.stack.append(_GlobalRef(index))
            return
        self.findings.append(
            self.ctx.finding(
                PKL_UNRESOLVED_GLOBAL,
                "STACK_GLOBAL with a non-constant module or name; the import cannot be resolved",
                pos,
            )
        )
        self.stack.append(_Marker.UNKNOWN)

    def op_put(self, arg: object, _pos: int | None) -> None:
        self.memo[int(str(arg))] = self._peek()

    def op_memoize(self, _arg: object, _pos: int | None) -> None:
        self.memo[len(self.memo)] = self._peek()

    def op_get(self, arg: object, _pos: int | None) -> None:
        key = int(str(arg))
        if key not in self.memo:
            msg = f"memo key {key} was never stored"
            raise _MalformedError(msg)
        self.stack.append(self.memo[key])

    def op_tuple_n(self, size: int) -> None:
        self.stack.append(_Tuple(tuple(self._pop_n(size))))

    def op_tuple(self, _arg: object, _pos: int | None) -> None:
        self.stack.append(_Tuple(tuple(self._pop_to_mark())))

    def op_reduce(self, _arg: object, pos: int | None) -> None:
        args, func = self._pop(), self._pop()
        self.stack.append(self._call(func, args, "REDUCE", pos))

    def op_newobj(self, _arg: object, pos: int | None) -> None:
        args, cls = self._pop(), self._pop()
        self.stack.append(self._call(cls, args, "NEWOBJ", pos))

    def op_newobj_ex(self, _arg: object, pos: int | None) -> None:
        _kwargs, args, cls = self._pop(), self._pop(), self._pop()
        self.stack.append(self._call(cls, args, "NEWOBJ_EX", pos))

    def op_obj(self, _arg: object, pos: int | None) -> None:
        items = self._pop_to_mark()
        if not items:
            msg = "OBJ without a class"
            raise _MalformedError(msg)
        self.stack.append(self._call(items[0], _Tuple(tuple(items[1:])), "OBJ", pos))

    def op_empty_dict(self, _arg: object, _pos: int | None) -> None:
        self.stack.append(_Dict())

    def op_dict(self, _arg: object, _pos: int | None) -> None:
        target = _Dict()
        _set_items(target, self._pop_to_mark())
        self.stack.append(target)

    def op_setitem(self, _arg: object, _pos: int | None) -> None:
        value, key = self._pop(), self._pop()
        target = self._peek()
        if isinstance(target, _Dict):
            _set_items(target, [key, value])

    def op_setitems(self, _arg: object, _pos: int | None) -> None:
        items = self._pop_to_mark()
        target = self._peek()
        if isinstance(target, _Dict):
            _set_items(target, items)

    def op_build(self, _arg: object, pos: int | None) -> None:
        state = self._pop()
        target = self._peek()
        if self._is(target, _JOBLIB_WRAPPER) and isinstance(state, _Dict):
            self._consume_joblib_array(state, pos)

    def _consume_joblib_array(self, state: _Dict, pos: int | None) -> None:
        """Skip (or analyse) the array data ``joblib.load`` reads after this BUILD."""
        dtype = state.items.get("dtype")
        code = self._dtype_code(dtype)
        if code is not None and code[0] == "O":
            self._scan_object_array(self.reader, pos)
            return
        nbytes = _array_nbytes(state.items.get("shape"), code)
        if "numpy_array_alignment_bytes" in state.items and isinstance(
            state.items["numpy_array_alignment_bytes"], _Const
        ):
            padding = self.reader.read(1)
            if not padding:
                msg = "joblib array padding is truncated"
                raise _MalformedError(msg)
            nbytes += padding[0]
        _skip(self.reader, nbytes)

    def _dtype_code(self, dtype: _Value | None) -> tuple[str, int] | None:
        if dtype is None or not self._is(dtype, _NUMPY_DTYPE) or not isinstance(dtype, _Instance):
            return None
        first = dtype.args[0] if dtype.args else None
        if not isinstance(first, _Const) or not isinstance(first.value, str):
            return None
        match = _DTYPE_CODE.fullmatch(first.value)
        return (match.group(1), int(match.group(2))) if match else None

    def _scan_object_array(self, reader: BoundedReader, pos: int | None) -> None:
        if self.ctx.depth + 1 > self.ctx.limits.max_depth:
            msg = f"nesting depth limit of {self.ctx.limits.max_depth} reached (joblib array)"
            raise LimitExceededError(msg)
        outcome = scan_stream(reader, self.ctx.nested(f"joblib object array@{pos}"))
        self.findings.extend(outcome.findings)
        if not outcome.reached_stop:
            msg = "joblib object array pickle is incomplete"
            raise _MalformedError(msg)

    def op_ext(self, arg: object, pos: int | None) -> None:
        self.findings.append(
            self.ctx.finding(
                PKL_EXTENSION_OPCODE,
                f"extension code {arg} imports a global from the copyreg registry",
                pos,
                code=str(arg),
            )
        )
        self.stack.append(_Marker.UNKNOWN)

    # Results ----------------------------------------------------------------------

    def import_findings(self) -> list[Finding]:
        """One finding per distinct import (first occurrence, with a count)."""
        groups: dict[tuple[str, str, str | None], list[_Import]] = {}
        for record in self.imports:
            groups.setdefault((record.module, record.name, record.via), []).append(record)
        findings: list[Finding] = []
        for records in groups.values():
            findings.extend(self._findings_for(records))
        return findings

    def _findings_for(self, records: list[_Import]) -> list[Finding]:
        first = records[0]
        verdict = first.classification.verdict
        if verdict is Verdict.ALLOW:
            return []
        called = next((r.called_by for r in records if r.called_by), None)
        evidence = {
            "global": first.qualified,
            "opcode": first.opcode,
            "occurrences": str(len(records)),
            "called_by": called or "not called",
            "matched": first.classification.matched,
        }
        how = f" via {first.via}" if first.via else ""
        call = f"called by {called}" if called else "imported, not called"
        findings: list[Finding] = []
        if verdict is Verdict.DENY:
            rule, severity = (
                PKL_DANGEROUS_GLOBAL,
                first.classification.severity or Severity.CRITICAL,
            )
            match = first.classification.matched
            matched_note = "" if match == first.qualified else f"; matches deny entry {match}"
            message = f"imports {first.qualified}{how} ({call}){matched_note}"
        else:
            rule, severity = PKL_UNKNOWN_GLOBAL, PKL_UNKNOWN_GLOBAL.severity
            message = f"imports {first.qualified}{how}, which is not on the allow list ({call})"
        location = Location(self.ctx.path, self.ctx.member, first.offset)
        findings.append(Finding(rule.rule_id, severity, message, location, evidence))
        if "." in first.name:
            findings.append(
                Finding(
                    PKL_ATTRIBUTE_TRAVERSAL.rule_id,
                    PKL_ATTRIBUTE_TRAVERSAL.severity,
                    f"imports {first.qualified} via attribute traversal of a dotted name",
                    location,
                    evidence,
                )
            )
        return findings


def _set_items(target: _Dict, flat: list[_Value]) -> None:
    """Store alternating key/value items whose keys are constant strings."""
    for key, value in zip(flat[::2], flat[1::2], strict=False):
        if isinstance(key, _Const) and isinstance(key.value, str):
            target.items[key.value] = value


def _array_nbytes(shape: _Value | None, code: tuple[str, int] | None) -> int:
    """Byte size of a joblib array from its ``shape`` tuple and dtype code."""
    if code is None or not isinstance(shape, _Tuple):
        msg = "cannot determine the size of a joblib array (unsupported dtype or shape)"
        raise _MalformedError(msg)
    dims = [d.value for d in shape.items if isinstance(d, _Const) and isinstance(d.value, int)]
    if len(dims) != len(shape.items) or any(d < 0 for d in dims):
        msg = "joblib array shape is not a tuple of non-negative integers"
        raise _MalformedError(msg)
    kind, size = code
    itemsize = size * _UNICODE_WIDTH if kind == "U" else size
    return math.prod(dims) * itemsize


def _skip(reader: BoundedReader, count: int) -> None:
    """Consume ``count`` bytes in bounded chunks."""
    remaining = count
    while remaining:
        chunk = reader.read(min(remaining, _SKIP_CHUNK))
        if not chunk:
            msg = f"joblib array data is truncated ({remaining} bytes missing)"
            raise _MalformedError(msg)
        remaining -= len(chunk)


def _const(arg: object) -> _Const:
    """Wrap the argument of a string, bytes or integer opcode."""
    if isinstance(arg, str | bytes | int):
        return _Const(arg)
    if isinstance(arg, bytearray):
        return _Const(bytes(arg))
    msg = f"unexpected constant argument of type {type(arg).__name__}"
    raise _MalformedError(msg)


def _tuple_handler(size: int) -> Callable[[_Machine, object, int | None], None]:
    return lambda machine, _arg, _pos: machine.op_tuple_n(size)


_HANDLERS: dict[str, Callable[[_Machine, object, int | None], None]] = {
    "GLOBAL": _Machine.op_global,
    "INST": _Machine.op_inst,
    "STACK_GLOBAL": _Machine.op_stack_global,
    "PUT": _Machine.op_put,
    "BINPUT": _Machine.op_put,
    "LONG_BINPUT": _Machine.op_put,
    "MEMOIZE": _Machine.op_memoize,
    "GET": _Machine.op_get,
    "BINGET": _Machine.op_get,
    "LONG_BINGET": _Machine.op_get,
    "TUPLE": _Machine.op_tuple,
    "REDUCE": _Machine.op_reduce,
    "NEWOBJ": _Machine.op_newobj,
    "NEWOBJ_EX": _Machine.op_newobj_ex,
    "OBJ": _Machine.op_obj,
    "EXT1": _Machine.op_ext,
    "EXT2": _Machine.op_ext,
    "EXT4": _Machine.op_ext,
    "EMPTY_DICT": _Machine.op_empty_dict,
    "DICT": _Machine.op_dict,
    "SETITEM": _Machine.op_setitem,
    "SETITEMS": _Machine.op_setitems,
    "BUILD": _Machine.op_build,
    **{name: _tuple_handler(size) for name, size in _TUPLE_SIZES.items()},
}


@dataclass(frozen=True, slots=True)
class StreamOutcome:
    """Result of analysing one pickle stream.

    Attributes:
        findings: Findings for the stream (including nested pickles).
        reached_stop: The ``STOP`` opcode was reached (the stream is complete).
        looks_like_pickle: The stream reached ``STOP`` or imported a global whose
            module and name are valid dotted identifiers; used to decide whether a file of
            unknown format is a protocol 0/1 pickle.
    """

    findings: tuple[Finding, ...]
    reached_stop: bool
    looks_like_pickle: bool


def _is_importable(record: _Import) -> bool:
    """Whether module and name are dotted identifiers, unlike the words of a text file."""
    return all(part.isidentifier() for part in f"{record.module}.{record.name}".split("."))


def scan_stream(reader: BoundedReader, ctx: StreamContext) -> StreamOutcome:
    """Analyse one pickle stream, from the current position up to its ``STOP``.

    Args:
        reader: Positioned at the first opcode of the stream.
        ctx: Location, policy and limits.

    Returns:
        The outcome; problems in the stream are reported as findings, never raised.
    """
    machine = _Machine(ctx, reader)
    try:
        machine.run()
    except (ValueError, _MalformedError) as exc:
        machine.findings.append(
            ctx.finding(PKL_MALFORMED, f"malformed pickle: {exc}", reader.tell(), error=str(exc))
        )
    except LimitExceededError as exc:
        machine.findings.append(ctx.finding(SCAN_LIMIT, str(exc), reader.tell()))
    except StreamReadError as exc:
        machine.findings.append(ctx.finding(FMT_MALFORMED_CONTAINER, str(exc), reader.tell()))
    findings = machine.import_findings() + machine.findings
    plausible = any(_is_importable(record) for record in machine.imports)
    return StreamOutcome(tuple(findings), machine.reached_stop, machine.reached_stop or plausible)


def scan_pickles(
    reader: BoundedReader, ctx: StreamContext, *, probe: bool = False
) -> list[Finding] | None:
    """Analyse one pickle stream and any pickle streams concatenated after it.

    Legacy (non-zip) PyTorch files and some joblib files store several pickles back
    to back; ``torch.load`` unpickles each of them, so every one is analysed. After
    each ``STOP`` the scan continues only if the next bytes are a pickle header.

    Args:
        reader: Positioned at the start of the first stream.
        ctx: Location, policy and limits.
        probe: The format is unknown; return ``None`` if the first stream does not
            look like a pickle instead of reporting it as malformed.

    Returns:
        The findings, or ``None`` in probe mode when the data is not a pickle.
    """
    findings: list[Finding] = []
    for index in range(ctx.limits.max_streams):
        outcome = scan_stream(reader, ctx)
        if probe and index == 0 and not outcome.looks_like_pickle:
            return None
        findings.extend(outcome.findings)
        if not outcome.reached_stop or not _next_is_pickle(reader, ctx, findings):
            return findings
    message = f"limit of {ctx.limits.max_streams} pickle streams per file reached"
    findings.append(ctx.finding(SCAN_LIMIT, message, reader.tell()))
    return findings


def _next_is_pickle(reader: BoundedReader, ctx: StreamContext, findings: list[Finding]) -> bool:
    """Whether another pickle header follows; read problems are added to ``findings``."""
    try:
        return sniff(reader.peek(_NEXT_PICKLE_PEEK)) is Kind.PICKLE
    except StreamReadError as exc:
        findings.append(ctx.finding(FMT_MALFORMED_CONTAINER, str(exc), reader.tell()))
    return False


def scan_embedded_pickle(data: bytes, ctx: StreamContext, offset: int | None) -> list[Finding]:
    """Analyse a pickle embedded as a bytes constant at ``offset`` in another pickle."""
    if ctx.depth + 1 > ctx.limits.max_depth:
        message = f"nesting depth limit of {ctx.limits.max_depth} reached (embedded pickle)"
        return [ctx.finding(SCAN_LIMIT, message, offset)]
    nested = ctx.nested(f"embedded pickle@{offset}")
    reader = BoundedReader(io.BytesIO(data), ctx.limits.max_stream_bytes, "embedded pickle size")
    return scan_pickles(reader, nested) or []
