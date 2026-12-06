"""Catalogue of every finding ID ModelSentry can report, with its documentation.

Each :class:`Rule` carries everything its reference page needs (description,
example evidence, remediation, false positives and references). The pages under
``docs/reference/findings/`` are generated from this module with
``modelsentry rules docs`` and a test fails if they drift, so every finding ID always
has a documentation page (project gate in AGENTS.md section A.6).

Rule IDs are stable and never reused. Severity here is the default; a rule may
report a different severity per occurrence (for example a deny-list entry in the
pickle policy can be ``high`` instead of ``critical``).
"""

from dataclasses import dataclass

from modelsentry.findings import Severity

_PICKLE_DOCS = ("Python pickle module warning", "https://docs.python.org/3/library/pickle.html")
_PICKLETOOLS = (
    "pickletools (opcode reference)",
    "https://docs.python.org/3/library/pickletools.html",
)
_CWE_502 = (
    "CWE-502: Deserialization of Untrusted Data",
    "https://cwe.mitre.org/data/definitions/502.html",
)
_CWE_400 = (
    "CWE-400: Uncontrolled Resource Consumption",
    "https://cwe.mitre.org/data/definitions/400.html",
)
_ATLAS = ("MITRE ATLAS AML.T0011.000 Unsafe AI Artifacts", "https://atlas.mitre.org/")
_PEP_3154 = ("PEP 3154: Pickle protocol 4 (qualified names)", "https://peps.python.org/pep-3154/")
_COPYREG = ("copyreg (extension registry)", "https://docs.python.org/3/library/copyreg.html")
_TORCH_SER = (
    "PyTorch serialization semantics",
    "https://docs.pytorch.org/docs/stable/notes/serialization.html",
)
_DONT_LOAD = (
    "Do not load the file with pickle, torch.load(weights_only=False), joblib.load or "
    "numpy.load(allow_pickle=True). Obtain the model from a trusted source, or ask the "
    "publisher for a safetensors version."
)


@dataclass(frozen=True, slots=True)
class Rule:
    """One finding type and its documentation.

    Attributes:
        rule_id: Stable identifier, e.g. ``"MS-PKL-001"``.
        title: Short name.
        severity: Default severity.
        summary: One sentence: what was detected.
        description: Why it matters and how detection works.
        example: Example evidence line as printed by ``modelsentry scan``.
        remediation: What the user should do.
        false_positives: When the rule can fire on a harmless file, and how to tune it.
        references: ``(title, url)`` pairs.
    """

    rule_id: str
    title: str
    severity: Severity
    summary: str
    description: str
    example: str
    remediation: str
    false_positives: str
    references: tuple[tuple[str, str], ...]

    @property
    def doc_path(self) -> str:
        """Path of the reference page relative to ``docs/reference/findings/``."""
        return f"{self.rule_id}.md"


PKL_DANGEROUS_GLOBAL = Rule(
    "MS-PKL-001",
    "Dangerous global imported by a pickle",
    Severity.CRITICAL,
    "The pickle stream imports a callable on the deny list (for example `os.system`).",
    "Unpickling resolves every `GLOBAL`/`STACK_GLOBAL`/`INST` import and lets `REDUCE`, "
    "`OBJ` and `NEWOBJ` call it, so a pickle that imports `os.system`, `builtins.exec` or "
    "`subprocess.Popen` runs code the moment it is loaded. ModelSentry walks the opcodes "
    "with `pickletools.genops` (never `pickle.load`), simulates the stack and memo so "
    "memo-fed `STACK_GLOBAL` imports are resolved, follows `getattr(__import__(m), n)` "
    "chains, applies the Python 2 module aliases `pickle` itself applies (for example "
    "`__builtin__` to `builtins`), and matches each import against the deny list in "
    "the pickle policy (`modelsentry/models/policies/pickle.yaml`). The evidence says "
    "whether the import is also called.",
    "critical MS-PKL-001 model.pt:archive/data.pkl@412 imports os.system (called by REDUCE)",
    _DONT_LOAD,
    "Rare: deny-listed callables have no place in model weights. Research or test "
    "fixtures (like the ModelSentry corpus) trigger it on purpose.",
    (_PICKLE_DOCS, _CWE_502, _ATLAS),
)
PKL_UNKNOWN_GLOBAL = Rule(
    "MS-PKL-002",
    "Unknown global imported by a pickle",
    Severity.MEDIUM,
    "The pickle imports a callable that is on neither the allow list nor the deny list.",
    "Custom classes, third-party libraries and new framework helpers are not inherently "
    "dangerous, but any import gives the pickle author code that runs at load time. "
    "Unknown imports need a human to check what the callable does with attacker-chosen "
    "arguments.",
    "medium MS-PKL-002 model.pkl@88 imports sklearn.tree._classes.DecisionTreeClassifier",
    "Check what the callable does. If it is safe, add it to the `allow` section of a "
    "custom policy (`--policy my-policy.yaml`); if not, treat the file as malicious.",
    "Common for scikit-learn, XGBoost or other pickled estimators and for custom model "
    "classes. Extend the allow list with a custom policy instead of ignoring the finding.",
    (_PICKLE_DOCS, _CWE_502),
)
PKL_UNRESOLVED_GLOBAL = Rule(
    "MS-PKL-003",
    "Pickle import that cannot be resolved statically",
    Severity.HIGH,
    "A `STACK_GLOBAL` import takes its module or name from a value that is not a constant "
    "string, so the imported callable cannot be determined without running the pickle.",
    "Legitimate picklers push the module and name as plain strings (directly or via the "
    "memo) right before `STACK_GLOBAL`. Computing them at load time (for example from the "
    "result of another call) only makes sense to hide the import from scanners.",
    "high MS-PKL-003 model.pkl@57 STACK_GLOBAL with non-constant module or name",
    _DONT_LOAD,
    "None known for files written by `pickle.dumps`, PyTorch or joblib.",
    (_PICKLETOOLS, _CWE_502),
)
PKL_ATTRIBUTE_TRAVERSAL = Rule(
    "MS-PKL-004",
    "Pickle import traverses attributes (dotted name)",
    Severity.HIGH,
    "A global's name contains a dot, so unpickling walks attributes from the module "
    "(for example module `posixpath`, name `os.system` resolves to `os.system`).",
    "Since protocol 4, `pickle` resolves dotted qualified names attribute by attribute. "
    "That lets a pickle reach a dangerous callable through an innocent-looking module, "
    "bypassing deny lists keyed on the module. Dotted names are only reported when the "
    "exact `module` + `name` pair is not allow-listed; if any part of the path is on the "
    "deny list, MS-PKL-001 is reported as well.",
    "high MS-PKL-004 model.pkl@30 imports posixpath.os.system via attribute traversal",
    _DONT_LOAD,
    "Nested classes (`module.Outer.Inner`) pickled with protocol 4 or 5 use dotted names. "
    "Allow-list the exact pair in a custom policy if the class is trusted.",
    (_PEP_3154, _CWE_502),
)
PKL_EXTENSION_OPCODE = Rule(
    "MS-PKL-005",
    "Pickle uses the extension registry (EXT1/EXT2/EXT4)",
    Severity.HIGH,
    "The pickle refers to a global by an integer code from the `copyreg` extension "
    "registry instead of by name.",
    "The callable behind an extension code depends on the loading process's registry, "
    "so it cannot be checked statically. Standard libraries and ML frameworks do not "
    "register extension codes, so their use in a model file is suspicious.",
    "high MS-PKL-005 model.pkl@19 EXT1 code 240 imports an unknown registered global",
    _DONT_LOAD,
    "Only applications that call `copyreg.add_extension` produce these opcodes.",
    (_COPYREG, _CWE_502),
)
PKL_MALFORMED = Rule(
    "MS-PKL-006",
    "Malformed pickle stream",
    Severity.MEDIUM,
    "The pickle stream is truncated, contains an unknown opcode or has an inconsistent "
    "stack, so it could only be partly analysed.",
    "`pickle.load` executes opcodes one by one until it fails, so everything before the "
    "error still runs. Findings for the part before the error are reported; the rest of "
    "the stream was not analysed. Deliberately broken streams are a known way to make "
    "scanners give up early.",
    "medium MS-PKL-006 model.pkl@1024 malformed pickle: pickle exhausted before seeing STOP",
    "Re-download the file and compare its hash with the publisher's. Do not load a file "
    "that fails to parse.",
    "Truncated downloads. Uncompressed joblib files that embed raw NumPy array bytes "
    "inside the pickle stream are also reported (see the M1 known gaps).",
    (_PICKLETOOLS,),
)
FMT_NOT_ANALYSED = Rule(
    "MS-FMT-001",
    "Format not analysed",
    Severity.INFO,
    "The file was recognised (or not) but this version of ModelSentry has no analyzer "
    "for its format.",
    "Pickle-based formats (raw pickle, PyTorch zip and legacy checkpoints, joblib, "
    "NumPy `.npy`/`.npz`) are analysed. Keras, HDF5, GGUF, safetensors and ONNX analyzers "
    "arrive in milestone M2. Unknown files are tried as protocol 0/1 pickles (which have "
    "no magic bytes) before being reported here.",
    "info MS-FMT-001 model.gguf format gguf: no analyzer in this version",
    "Nothing to fix. Re-scan with a later ModelSentry version for full coverage.",
    "Not applicable (informational).",
    (_TORCH_SER,),
)
FMT_UNSUPPORTED_COMPRESSION = Rule(
    "MS-FMT-002",
    "Unsupported compression",
    Severity.MEDIUM,
    "The file is compressed with a codec ModelSentry cannot decompress (for example "
    "LZ4, which joblib supports), so its contents were not analysed.",
    "joblib can wrap pickles in zlib, gzip, bz2, xz/LZMA or LZ4. The first four are "
    "decompressed with the standard library; LZ4 needs a third-party library and is "
    "reported instead of being silently skipped.",
    "medium MS-FMT-002 model.joblib lz4-compressed content was not analysed",
    "Decompress the file in an isolated environment and scan the result, or treat it as untrusted.",
    "Any legitimate LZ4-compressed joblib file.",
    (_CWE_502,),
)
FMT_MALFORMED_CONTAINER = Rule(
    "MS-FMT-003",
    "Malformed container",
    Severity.MEDIUM,
    "A zip, tar, gzip, zlib, bz2, xz or `.npy` container is corrupt, so the pickle inside "
    "could not be fully extracted.",
    "Corrupt containers can be accidental, but they are also used to make one parser see "
    "different content than another. ModelSentry reports instead of guessing.",
    "medium MS-FMT-003 model.pt malformed zip: File is not a zip file",
    "Re-download the file and verify its hash.",
    "Truncated or partially written files.",
    (_TORCH_SER,),
)
SCAN_LIMIT = Rule(
    "MS-SCAN-001",
    "Scan stopped at a resource limit",
    Severity.HIGH,
    "A safety limit (file size, decompressed size, opcode count, zip members, nesting "
    "depth or pickle streams per file) was reached, so part of the file was not analysed.",
    "Limits stop decompression bombs and pathological inputs from exhausting memory or "
    "time. An incomplete scan must never look clean, so hitting a limit is itself a high "
    "finding: an attacker could pad a file to push a payload past the limit.",
    "high MS-SCAN-001 model.joblib decompressed size limit of 1073741824 bytes reached",
    "Raise the limit (see Configuration, `MODELSENTRY_MAX_*`) if the file is expected "
    "to be large, and scan again.",
    "Very large legitimate checkpoints when limits are set low.",
    (_CWE_400,),
)
SCAN_UNREADABLE = Rule(
    "MS-SCAN-002",
    "File could not be read",
    Severity.MEDIUM,
    "The operating system refused to read the file (permissions, I/O error) or it is "
    "not a regular file.",
    "Unreadable files cannot be checked, so they are reported rather than skipped.",
    "medium MS-SCAN-002 model.pt could not be read: Permission denied",
    "Fix permissions or scan the file where it can be read.",
    "Not applicable.",
    (),
)

RULES: tuple[Rule, ...] = (
    PKL_DANGEROUS_GLOBAL,
    PKL_UNKNOWN_GLOBAL,
    PKL_UNRESOLVED_GLOBAL,
    PKL_ATTRIBUTE_TRAVERSAL,
    PKL_EXTENSION_OPCODE,
    PKL_MALFORMED,
    FMT_NOT_ANALYSED,
    FMT_UNSUPPORTED_COMPRESSION,
    FMT_MALFORMED_CONTAINER,
    SCAN_LIMIT,
    SCAN_UNREADABLE,
)
"""Every rule, in documentation order."""

RULES_BY_ID = {rule.rule_id: rule for rule in RULES}


def rule_page(rule: Rule) -> str:
    """Render the Markdown reference page for ``rule``.

    Example:
        >>> rule_page(PKL_DANGEROUS_GLOBAL).splitlines()[0]
        '# MS-PKL-001: Dangerous global imported by a pickle'
    """
    references = "\n".join(f"- [{title}]({url})" for title, url in rule.references)
    sections = [
        f"# {rule.rule_id}: {rule.title}",
        "<!-- Generated by `modelsentry rules docs`; edit modelsentry/rules.py instead. -->",
        f"**Default severity:** {rule.severity}",
        rule.summary,
        f"## Description\n\n{rule.description}",
        f"## Example evidence\n\n```text\n{rule.example}\n```",
        f"## Remediation\n\n{rule.remediation}",
        f"## False positives and tuning\n\n{rule.false_positives}",
        f"## References\n\n{references or 'None.'}",
    ]
    return "\n\n".join(sections) + "\n"


def index_page() -> str:
    """Render the Markdown index of every rule."""
    rows = "\n".join(
        f"| [{rule.rule_id}]({rule.doc_path}) | {rule.title} | {rule.severity} |" for rule in RULES
    )
    return (
        "# Finding reference\n\n"
        "<!-- Generated by `modelsentry rules docs`; edit modelsentry/rules.py instead. -->\n\n"
        "Every finding ID ModelSentry reports, with its default severity. Each page "
        "explains the detection, shows example evidence and gives remediation and "
        "tuning advice.\n\n"
        "| ID | Title | Default severity |\n|---|---|---|\n"
        f"{rows}\n"
    )
