"""Find server-side template injection in chat templates without rendering them.

Loaders such as llama-cpp-python before 0.2.72 rendered a model's chat template in an
unsandboxed Jinja environment (CVE-2024-34359), so a template that walks from any
object to Python internals (``cycler.__init__.__globals__.os.popen(...)``) runs code.
Here the template is only *parsed*: :meth:`jinja2.Environment.parse` builds a syntax
tree and evaluates nothing (checked against Jinja 3.1.6). The tree is then searched for

* attribute, item, ``|attr`` and ``|map(attribute=...)`` access to names starting with
  ``__``, and to the frame attributes Jinja's own sandbox blocks;
* names built from pieces (``'__glo' ~ 'bals__'``, ``|join``, ``|reverse``, slices,
  ``{% set %}`` variables), by constant folding over strings;
* ``|attr`` with a name that cannot be determined;
* Jinja or web-framework globals that chat templates have no use for but every
  published gadget starts from (``cycler``, ``lipsum``, ``self``, ``config``, ...), and
  tags that load other templates.

Templates that pass are compared with a library of published ones
(:mod:`modelsentry.models.template_library`); an unknown template is informational.
"""

import re
from collections.abc import Callable, Iterable, Iterator
from dataclasses import dataclass, field
from itertools import product

from jinja2 import Environment, TemplateSyntaxError, nodes
from jinja2.ext import Extension
from jinja2.parser import Parser

from modelsentry.findings import Finding
from modelsentry.models.pickle_scan import StreamContext
from modelsentry.models.template_library import is_known_template
from modelsentry.models.text import shorten
from modelsentry.rules import (
    SCAN_LIMIT,
    TPL_INTERNALS,
    TPL_SUSPICIOUS,
    TPL_UNKNOWN,
    TPL_UNPARSABLE,
)

MAX_TEMPLATE_BYTES = 1024 * 1024
"""Longest template that is analysed; published ones are below 64 KiB."""

_MAX_FOLDED_LENGTH = 1024
_MAX_FOLDED_VALUES = 16
_MAX_PASSES = 4
_DUNDER = "__"
_DUNDER_TEXT = re.compile(
    r"__(?:class|mro|bases?|subclasses|globals|builtins|init|import|getattribute|"
    r"getattr|getitem|dict|code|closure|self|func|loader|reduce(?:_ex)?)__"
)
# jinja2/sandbox.py UNSAFE_*_ATTRIBUTES (3.1.6) without the dunder names, plus the frame
# members they lead to.
_FRAME_ATTRIBUTES = frozenset(
    {
        "gi_frame",
        "gi_code",
        "cr_frame",
        "cr_code",
        "ag_frame",
        "ag_code",
        "tb_frame",
        "f_globals",
        "f_locals",
        "f_builtins",
    }
)
_GADGET_GLOBALS = frozenset(
    {
        "cycler",
        "joiner",
        "lipsum",
        "self",
        "config",
        "request",
        "session",
        "url_for",
        "get_flashed_messages",
    }
)
_LOADING_TAGS = (nodes.Include, nodes.Import, nodes.FromImport, nodes.Extends)

type _Bindings = dict[str, frozenset[str]]


class _GenerationTag(Extension):
    """Parse ``{% generation %}`` blocks, which Transformers adds to Jinja."""

    def __init__(self, environment: Environment) -> None:
        """Register the tag name."""
        super().__init__(environment)
        self.tags = {"generation"}

    def parse(self, parser: Parser) -> list[nodes.Node]:
        """Return the statements inside the block."""
        next(parser.stream)
        return parser.parse_statements(("name:endgeneration",), drop_needle=True)


def _environment() -> Environment:
    # Never used to render; autoescape only keeps the constructor's default from
    # looking like an XSS bug.
    return Environment(autoescape=True, extensions=["jinja2.ext.loopcontrols", _GenerationTag])


def scan_template(source: str, ctx: StreamContext, offset: int | None = None) -> list[Finding]:
    """Analyse one chat template.

    Args:
        source: Template text.
        ctx: Location of the template.
        offset: Byte offset of the template in its file.

    Returns:
        At most one finding per rule and message. ``MS-TPL-004`` is only reported when
        nothing else is.
    """
    try:
        tree = _environment().parse(source)
        findings = _Analysis(ctx, offset).run(tree)
    except TemplateSyntaxError as exc:
        reason = shorten(f"{exc.message} (line {exc.lineno})")
        message = f"chat template cannot be parsed: {reason}"
        return [ctx.finding(TPL_UNPARSABLE, message, offset, error=reason)]
    except RecursionError:
        return [ctx.finding(SCAN_LIMIT, "chat template expressions nest too deeply", offset)]
    if findings or is_known_template(source):
        return findings
    message = "chat template passes every check but is not in the library of published templates"
    return [ctx.finding(TPL_UNKNOWN, message, offset)]


def _walk(root: nodes.Node) -> Iterator[nodes.Node]:
    """Yield ``root`` and every node below it in document order, without recursion."""
    stack = [root]
    while stack:
        node = stack.pop()
        yield node
        stack.extend(reversed(list(node.iter_child_nodes())))


@dataclass
class _Analysis:
    """One pass over a template's syntax tree."""

    ctx: StreamContext
    offset: int | None
    folder: "_Folder" = field(default_factory=lambda: _Folder({}))
    findings: dict[str, Finding] = field(default_factory=dict)
    named: set[str] = field(default_factory=set)

    def run(self, tree: nodes.Template) -> list[Finding]:
        all_nodes = list(_walk(tree))
        self.folder = _Folder(_bindings(all_nodes))
        assigned = {n.name for n in all_nodes if isinstance(n, nodes.Name) and n.ctx != "load"}
        for node in all_nodes:
            self._check_access(node)
            self._check_text(node)
            self._check_gadget(node, assigned)
        return list(self.findings.values())

    def _check_access(self, node: nodes.Node) -> None:
        if isinstance(node, nodes.Getattr):
            self._check_names([node.attr], node)
        elif isinstance(node, nodes.Getitem):
            self._check_names(self.folder.fold(node.arg) or (), node)
        elif isinstance(node, nodes.Filter):
            self._check_filter(node)

    def _check_filter(self, node: nodes.Filter) -> None:
        arguments = [*node.args, *(kw.value for kw in node.kwargs)]
        for argument in arguments:
            names = self.folder.fold(argument) or frozenset()
            self._check_names([part for name in names for part in name.split(".")], node)
        if node.name == "attr" and not all(isinstance(a, nodes.Const) for a in arguments):
            message = "reads an attribute whose name is computed at render time"
            self._add(node, message, access="|attr")

    def _check_names(self, names: Iterable[str], node: nodes.Node) -> None:
        for name in sorted(names):
            if name.startswith(_DUNDER) or name in _FRAME_ATTRIBUTES:
                self.named.add(name)
                self._add(node, f"accesses Python internals: {shorten(name)}", access=name)

    def _check_text(self, node: nodes.Node) -> None:
        """Dunder names in any string an expression produces, e.g. a ``format`` spec.

        Names already reported as an access are skipped (parents are visited first).
        """
        if isinstance(node, nodes.TemplateData) or not isinstance(node, nodes.Expr):
            return
        for text in self.folder.fold(node) or ():
            match = _DUNDER_TEXT.search(text)
            if match and match[0] not in self.named:
                name = match[0]
                self._add(node, f"builds the name of a Python internal: {name}", access=name)

    def _check_gadget(self, node: nodes.Node, assigned: set[str]) -> None:
        if isinstance(node, _LOADING_TAGS):
            tag = type(node).__name__.lower()
            self._add(node, f"loads another template ({tag})", suspicious=True, tag=tag)
        elif isinstance(node, nodes.Name) and node.name in _GADGET_GLOBALS - assigned:
            message = f"uses the global {node.name!r}, a common injection gadget"
            self._add(node, message, suspicious=True, name=node.name)

    def _add(
        self, node: nodes.Node, message: str, *, suspicious: bool = False, **evidence: str
    ) -> None:
        rule = TPL_SUSPICIOUS if suspicious else TPL_INTERNALS
        text = f"chat template {message} (line {node.lineno})"
        detail = {key: shorten(value) for key, value in evidence.items()}
        detail["line"] = str(node.lineno)
        finding = self.ctx.finding(rule, text, self.offset, evidence=detail)
        self.findings.setdefault(message, finding)


def _bindings(all_nodes: list[nodes.Node]) -> _Bindings:
    """Collect the constant strings each ``{% set %}`` variable can hold.

    Variables may be defined from other variables in any order, so the collection is
    repeated until it is stable (a bounded number of times).
    """
    bindings: _Bindings = {}
    assignments = [n for n in all_nodes if isinstance(n, nodes.Assign | nodes.AssignBlock)]
    for _ in range(_MAX_PASSES):
        folder = _Folder(bindings)
        updated: _Bindings = dict(bindings)
        for node in assignments:
            target = _target_name(node.target)
            values = folder.assigned_value(node)
            if target and values:
                merged = updated.get(target, frozenset()) | values
                updated[target] = frozenset(sorted(merged)[:_MAX_FOLDED_VALUES])
        if updated == bindings:
            break
        bindings = updated
    return bindings


def _target_name(target: nodes.Node) -> str | None:
    if isinstance(target, nodes.Name):
        return target.name
    if isinstance(target, nodes.NSRef):
        return f"{target.name}.{target.attr}"
    return None


def _reference(node: nodes.Name | nodes.Getattr) -> str:
    """Key of ``name`` or ``namespace.name`` in the bindings (empty if neither)."""
    if isinstance(node, nodes.Name):
        return node.name
    return f"{node.node.name}.{node.attr}" if isinstance(node.node, nodes.Name) else ""


def _integer(node: nodes.Node) -> int | None:
    """Value of an integer literal, possibly negated."""
    if isinstance(node, nodes.Neg):
        value = _integer(node.node)
        return None if value is None else -value
    if isinstance(node, nodes.Const) and isinstance(node.value, int):
        return node.value
    return None


_STRING_FILTERS: dict[str, Callable[[str], str]] = {
    "lower": str.lower,
    "upper": str.upper,
    "trim": str.strip,
    "string": str,
    "safe": str,
    "reverse": lambda text: text[::-1],
}


@dataclass
class _Folder:
    """Evaluate string expressions to the set of values they can have.

    ``None`` means "not a known string". Results are memoised per node, which keeps
    long concatenations linear.
    """

    bindings: _Bindings
    cache: dict[int, frozenset[str] | None] = field(default_factory=dict)

    def fold(self, node: nodes.Node) -> frozenset[str] | None:
        """Return the possible string values of ``node``, or ``None``."""
        key = id(node)
        if key not in self.cache:
            values = self._fold(node)
            if values is not None and any(len(v) > _MAX_FOLDED_LENGTH for v in values):
                values = None
            self.cache[key] = values
        return self.cache[key]

    def assigned_value(self, node: nodes.Assign | nodes.AssignBlock) -> frozenset[str] | None:
        """Value stored by ``{% set x = ... %}`` or ``{% set x %}...{% endset %}``."""
        if isinstance(node, nodes.Assign):
            return self.fold(node.node)
        parts = [child for out in node.body for child in out.iter_child_nodes()]
        return self._concat(parts)

    def _fold(self, node: nodes.Node) -> frozenset[str] | None:
        values: frozenset[str] | None
        match node:
            case nodes.Const(value=str() as value) | nodes.TemplateData(data=value):
                values = frozenset({value})
            case nodes.Name() | nodes.Getattr():
                values = self.bindings.get(_reference(node))
            case nodes.Concat():
                values = self._concat(node.nodes)
            case nodes.Add():
                values = self._concat([node.left, node.right])
            case nodes.Mul(right=nodes.Const(value=int() as count)):
                values = self._map(node.left, lambda s: s * min(count, _MAX_FOLDED_LENGTH + 1))
            case nodes.Filter(node=nodes.Node() as operand):
                values = self._filter(node, operand)
            case nodes.Getitem(arg=nodes.Slice() as part):
                values = self._slice(node.node, part)
            case _:
                values = None
        return values

    def _concat(self, parts: list[nodes.Expr] | list[nodes.Node]) -> frozenset[str] | None:
        options = [self.fold(part) for part in parts]
        known = [option for option in options if option is not None]
        count = 1
        for option in known:
            count *= len(option)
        if len(known) != len(options) or count > _MAX_FOLDED_VALUES:
            return None
        return frozenset("".join(combination) for combination in product(*known))

    def _filter(self, node: nodes.Filter, operand: nodes.Node) -> frozenset[str] | None:
        if node.name == "join" and isinstance(operand, nodes.List | nodes.Tuple):
            separator = self.fold(node.args[0]) if node.args else frozenset({""})
            if separator != frozenset({""}):
                return None
            return self._concat(operand.items)
        if node.name == "replace" and len(node.args) == len(("old", "new")):
            old, new = (self.fold(argument) for argument in node.args)
            if old and new and len(old) == len(new) == 1:
                before, after = min(old), min(new)
                return self._map(operand, lambda s: s.replace(before, after))
            return None
        transform = _STRING_FILTERS.get(node.name)
        return self._map(operand, transform) if transform else None

    def _slice(self, operand: nodes.Node, part: nodes.Slice) -> frozenset[str] | None:
        bounds: list[int | None] = []
        for node in (part.start, part.stop, part.step):
            if node is not None and _integer(node) is None:
                return None
            bounds.append(None if node is None else _integer(node))
        if bounds[-1] == 0:
            return None
        return self._map(operand, lambda s: s[slice(*bounds)])

    def _map(self, operand: nodes.Node, change: Callable[[str], str]) -> frozenset[str] | None:
        values = self.fold(operand)
        return None if values is None else frozenset(change(value) for value in values)
