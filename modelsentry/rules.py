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
# ATLAS IDs and names: content version 2026.12, checked on 2026-12-24.
_ATLAS = ("MITRE ATLAS AML.T0011.000 Unsafe AI Artifacts", "https://atlas.mitre.org/")
_ATLAS_PACKAGE = ("MITRE ATLAS AML.T0011.001 Malicious Package", "https://atlas.mitre.org/")
_ATLAS_RUG_PULL = ("MITRE ATLAS AML.T0109 AI Supply Chain Rug Pull", "https://atlas.mitre.org/")
_ATLAS_TOOL = ("MITRE ATLAS AML.T0110 AI Agent Tool Poisoning", "https://atlas.mitre.org/")
_GIT_LFS = ("Git LFS pointer files", "https://github.com/git-lfs/git-lfs/blob/main/docs/spec.md")
_PEP_3154 = ("PEP 3154: Pickle protocol 4 (qualified names)", "https://peps.python.org/pep-3154/")
_COPYREG = ("copyreg (extension registry)", "https://docs.python.org/3/library/copyreg.html")
_PICKLESCAN_CRC = (
    "CVE-2025-10156: wrong zip checksum hides a pickle from picklescan",
    "https://osv.dev/vulnerability/GHSA-mjqp-26hc-grxg",
)
_TORCH_SER = (
    "PyTorch serialization semantics",
    "https://docs.pytorch.org/docs/stable/notes/serialization.html",
)
_CWE_22 = ("CWE-22: Path Traversal", "https://cwe.mitre.org/data/definitions/22.html")
_CWE_73 = (
    "CWE-73: External Control of File Name or Path",
    "https://cwe.mitre.org/data/definitions/73.html",
)
_CWE_1336 = (
    "CWE-1336: Improper Neutralization of Special Elements Used in a Template Engine",
    "https://cwe.mitre.org/data/definitions/1336.html",
)
_KERAS_SAVING = ("Keras: custom objects", "https://keras.io/guides/serialization_and_saving/")
_JINJA_SANDBOX = ("Jinja sandbox", "https://jinja.palletsprojects.com/en/stable/sandbox/")
_CHAT_TEMPLATES = (
    "Transformers: chat templates",
    "https://huggingface.co/docs/transformers/main/en/chat_templating",
)
_CVE_2024_34359 = ("CVE-2024-34359", "https://nvd.nist.gov/vuln/detail/CVE-2024-34359")
_SAFETENSORS_FORMAT = (
    "safetensors format",
    "https://github.com/huggingface/safetensors#format",
)
_ONNX_EXTERNAL_DATA = (
    "ONNX external data",
    "https://github.com/onnx/onnx/blob/main/docs/ExternalData.md",
)
_TOOL_POISONING = (
    "Invariant Labs: MCP tool poisoning attacks",
    "https://invariantlabs.ai/blog/mcp-security-notification",
)
_OWASP_MCP03 = (
    "OWASP MCP Top 10: MCP03 Tool Poisoning",
    "https://owasp.org/www-project-mcp-top-10/2025/MCP03-2025%E2%80%93Tool-Poisoning",
)
_UNICODE_TAGS = (
    "Unicode Standard: tag characters",
    "https://www.unicode.org/charts/PDF/UE0000.pdf",
)
_NPX = ("npm: npx", "https://docs.npmjs.com/cli/v11/commands/npx")
_UVX = ("uv: using tools", "https://docs.astral.sh/uv/guides/tools/")
_CWE_494 = (
    "CWE-494: Download of Code Without Integrity Check",
    "https://cwe.mitre.org/data/definitions/494.html",
)
_NPM_SCRIPTS = ("npm: scripts", "https://docs.npmjs.com/cli/v11/using-npm/scripts")
_OSV = ("OSV: open source vulnerabilities", "https://osv.dev/")
_SEMGREP_TAINT = (
    "Semgrep: taint analysis",
    "https://semgrep.dev/docs/writing-rules/data-flow/taint-mode",
)
_CWE_78 = ("CWE-78: OS Command Injection", "https://cwe.mitre.org/data/definitions/78.html")
_CWE_94 = ("CWE-94: Code Injection", "https://cwe.mitre.org/data/definitions/94.html")
_CWE_201 = (
    "CWE-201: Insertion of Sensitive Information Into Sent Data",
    "https://cwe.mitre.org/data/definitions/201.html",
)
_CWE_552 = (
    "CWE-552: Files or Directories Accessible to External Parties",
    "https://cwe.mitre.org/data/definitions/552.html",
)
_STRACE = ("strace", "https://strace.io/")
_CWE_427 = (
    "CWE-427: Uncontrolled Search Path Element",
    "https://cwe.mitre.org/data/definitions/427.html",
)
_CWE_1395 = (
    "CWE-1395: Dependency on Vulnerable Third-Party Component",
    "https://cwe.mitre.org/data/definitions/1395.html",
)
_CWE_1357 = (
    "CWE-1357: Reliance on Insufficiently Trustworthy Component",
    "https://cwe.mitre.org/data/definitions/1357.html",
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
KER_BYTECODE = Rule(
    "MS-KER-001",
    "Keras model carries serialized code",
    Severity.HIGH,
    "The model configuration contains Python bytecode (a `Lambda` layer) or a pickled "
    "torch module (`TorchModuleWrapper`).",
    "`Lambda` layers built from a Python lambda are saved as base64 `marshal` bytecode, "
    "which the loader turns back into a function and calls. Keras 3 refuses this in safe "
    "mode, the default, but `safe_mode=False`, legacy tf-keras loaders and the `.h5` format "
    "in Keras before 3.11.3 (CVE-2025-9905) run it. `TorchModuleWrapper` stores a pickle "
    "that Keras 3.11.0 to 3.11.2 loaded even in safe mode (CVE-2025-49655). ModelSentry "
    "parses the configuration as JSON and never decodes the bytecode.",
    "high MS-KER-001 model.keras:config.json Lambda 'lambda' carries Python bytecode",
    "Do not load the model with `safe_mode=False` or a legacy loader. Ask the publisher to "
    "replace the lambda with a built-in or registered layer.",
    "Legitimate models use `Lambda` layers for small tensor operations; bytecode cannot be "
    "reviewed from the file, so they are reported too.",
    (
        ("Keras Lambda layer", "https://keras.io/api/layers/core_layers/lambda/"),
        ("CVE-2025-9905", "https://nvd.nist.gov/vuln/detail/CVE-2025-9905"),
        ("CVE-2025-49655", "https://nvd.nist.gov/vuln/detail/CVE-2025-49655"),
        _CWE_502,
        _ATLAS,
    ),
)
KER_DANGEROUS_CALLABLE = Rule(
    "MS-KER-002",
    "Keras model references a dangerous callable",
    Severity.CRITICAL,
    "The model configuration names a function such as `os.system` or "
    "`keras.utils.get_file` as part of the model.",
    "Keras rebuilds objects from a module and a name in the configuration. Early "
    "Keras 3 imported any module and called the result even in safe mode (CVE-2025-1550), and "
    "Keras' own helpers could then be used to download files (CVE-2025-8747). References "
    "are checked against the deny list of the pickle policy (reported at that entry's "
    "severity), against the functions Keras itself refuses as non-modeling, and against "
    "TensorFlow file APIs reachable through `TFOpLambda` (both high).",
    "critical MS-KER-002 model.keras:config.json configuration references os.system",
    "Do not load the model. No Keras version needs such a reference.",
    "None known. A custom function that shares its module with a deny-listed one can be "
    "handled with a custom policy.",
    (
        ("CVE-2025-1550", "https://nvd.nist.gov/vuln/detail/CVE-2025-1550"),
        ("CVE-2025-8747", "https://nvd.nist.gov/vuln/detail/CVE-2025-8747"),
        _CWE_502,
        _ATLAS,
    ),
)
KER_CUSTOM_OBJECT = Rule(
    "MS-KER-003",
    "Keras model needs a custom object",
    Severity.MEDIUM,
    "The model uses a class or function that does not ship with Keras.",
    "Such a model only loads after the user registers the class or passes "
    "`custom_objects`, usually by running code the publisher supplies next to the model. "
    "That code needs the same scrutiny as the model. Keras 3 configurations name the "
    "module of each object; legacy ones carry only a class name, which is compared with "
    "the public API of Keras 3 and tf-keras (`modelsentry/models/policies/keras.yaml`).",
    "medium MS-KER-003 model.h5:model_config model needs the custom class CapsuleLayer",
    "Review the code that defines the object before you import it.",
    "Expected for research models and for layers from add-on libraries. New built-in "
    "Keras classes are reported until the list is updated.",
    (_KERAS_SAVING,),
)
KER_EXTERNAL_FILE = Rule(
    "MS-KER-004",
    "Keras or HDF5 file reads another file",
    Severity.HIGH,
    "The file refers to a second file or URL that is read when the model is loaded.",
    "HDF5 supports external links, external storage and virtual datasets. A weights file "
    "can use them to pull any readable file into a tensor, from where it leaks "
    "(CVE-2026-1669). Lookup layers accept a path or URL as `vocabulary` "
    "(CVE-2025-12058), and `TFSMLayer` loads a whole SavedModel from a path. Keras stores "
    "all of these inside the model when it saves, so an outside reference is unusual. "
    "Only link and storage properties are read; the target is never opened.",
    "high MS-KER-004 model.weights.h5 HDF5 object /w stores data in the external file "
    "'/etc/passwd'",
    "Do not load the model where sensitive files are readable. Ask the publisher for a "
    "self-contained file.",
    "Scientific HDF5 collections use external links and virtual datasets on purpose; "
    "model weights do not.",
    (
        ("CVE-2026-1669", "https://nvd.nist.gov/vuln/detail/CVE-2026-1669"),
        ("CVE-2025-12058", "https://nvd.nist.gov/vuln/detail/CVE-2025-12058"),
        _CWE_73,
    ),
)
TPL_INTERNALS = Rule(
    "MS-TPL-001",
    "Chat template reaches Python internals",
    Severity.HIGH,
    "The Jinja chat template accesses names such as `__globals__`, or computes an "
    "attribute name at render time.",
    "From any object, a chain like `cycler.__init__.__globals__.os.popen(...)` reaches the "
    "operating system. Loaders that render the template without Jinja's sandbox, such as "
    "llama-cpp-python before 0.2.72 (CVE-2024-34359), then run the attacker's command. "
    "The template is parsed to a syntax tree and never rendered; string constants, "
    "concatenation, `join`, `replace`, `reverse`, slices and `set` variables are followed "
    "so that split-up names are recognised.",
    "high MS-TPL-001 model.gguf:tokenizer.chat_template@213 chat template accesses Python "
    "internals: __globals__ (line 1)",
    "Do not use the model with a loader that renders templates. Replace the template with "
    "the one from the original model.",
    "None in the 88 published templates of the built-in library.",
    (_CVE_2024_34359, _JINJA_SANDBOX, _CWE_1336),
)
TPL_SUSPICIOUS = Rule(
    "MS-TPL-002",
    "Chat template uses a suspicious construct",
    Severity.MEDIUM,
    "The template uses a Jinja or web-framework global that injection gadgets start from "
    "(`cycler`, `joiner`, `lipsum`, `self`, `config`, `request`, ...) or loads another "
    "template.",
    "Chat templates format messages; they have no use for these names. Their presence "
    "does not prove an attack, but it catches gadgets whose attribute names are hidden "
    "too well for MS-TPL-001. A variable the template defines itself is not reported.",
    "medium MS-TPL-002 model.gguf:tokenizer.chat_template@213 chat template uses the global "
    "'cycler', a common injection gadget (line 1)",
    "Read the template before you use the model.",
    "A runtime that passes its own `config` variable to the template.",
    (_CVE_2024_34359, _CWE_1336),
)
TPL_UNPARSABLE = Rule(
    "MS-TPL-003",
    "Chat template cannot be parsed",
    Severity.MEDIUM,
    "Jinja reports a syntax error, so the template could not be checked.",
    "The parser accepts standard Jinja, `break`/`continue` and the `generation` tag that "
    "Transformers adds. Anything else fails in most loaders as well, or targets a loader "
    "with its own extensions.",
    "medium MS-TPL-003 model.gguf:tokenizer.chat_template@213 chat template cannot be "
    "parsed: unexpected '}' (line 3)",
    "Compare the template with the one from the original model.",
    "Templates that rely on a tag of one specific runtime.",
    (_CHAT_TEMPLATES,),
)
TPL_UNKNOWN = Rule(
    "MS-TPL-004",
    "Chat template is not a known published one",
    Severity.INFO,
    "The template passed every check, but its hash is not in the library of published templates.",
    "The library holds hashes of the templates in llama.cpp's repository at a pinned "
    "commit (`modelsentry/models/policies/chat_templates.yaml`). Line endings and trailing "
    "spaces are ignored. A template can also mislead a model through its wording, which "
    "no syntax check detects; an unknown template is a hint to read it once.",
    "info MS-TPL-004 model.gguf:tokenizer.chat_template@213 chat template passes every "
    "check but is not in the library of published templates",
    "Optional: compare the template with the one from the original model.",
    "Expected for most fine-tuned models.",
    (_CHAT_TEMPLATES,),
)
ONNX_EXTERNAL_PATH = Rule(
    "MS-ONNX-001",
    "ONNX tensor data outside the model directory",
    Severity.HIGH,
    "A tensor's external data location is absolute, contains `..` or is a URL.",
    "Large ONNX models keep tensors in side files named relative to the model. Libraries "
    "that did not confine the name let a model read any file the process can read "
    "(CVE-2022-25882, bypassed again in CVE-2024-27318). Locations are checked in "
    "initializers, node attributes, subgraphs, functions and training graphs, with `/` "
    "and `\\` treated alike. The target is never opened.",
    "high MS-ONNX-001 model.onnx@57 tensor data is read from '../../etc/passwd', outside "
    "the model directory",
    "Do not load the model. A correct export stores its data next to the model file.",
    "None known; the ONNX specification forbids `..` in locations.",
    (
        ("CVE-2024-27318", "https://nvd.nist.gov/vuln/detail/CVE-2024-27318"),
        ("CVE-2022-25882", "https://nvd.nist.gov/vuln/detail/CVE-2022-25882"),
        _ONNX_EXTERNAL_DATA,
        _CWE_22,
    ),
)
ONNX_CUSTOM_DOMAIN = Rule(
    "MS-ONNX-002",
    "ONNX model uses a custom operator domain",
    Severity.MEDIUM,
    "The graph uses operators outside the standard ONNX and ONNX Runtime domains.",
    "Custom operators only run after the user registers a native library or Python code "
    "that implements them, and that code runs with full privileges. Operators the model "
    "defines itself as ONNX functions are not reported.",
    "medium MS-ONNX-002 model.onnx@57 custom operator domain 'com.example': Decode",
    "Find out which library provides the domain and whether you trust it.",
    "Expected for models that use ONNX Runtime extensions or vendor accelerators.",
    (
        (
            "ONNX Runtime custom operators",
            "https://onnxruntime.ai/docs/reference/operators/add-custom-op.html",
        ),
    ),
)
ST_OUT_OF_BOUNDS = Rule(
    "MS-ST-001",
    "Safetensors header points outside the file",
    Severity.HIGH,
    "The declared header length or a tensor's data offset lies beyond the end of the file "
    "or above the format's 100 MB header limit.",
    "A parser that trusts these numbers reads out of bounds or allocates an arbitrary "
    "amount of memory. The reference implementation rejects such files; other "
    "implementations may not.",
    "high MS-ST-001 model.safetensors tensor 'b' at [16, 1048576] lies outside the 32-byte "
    "data buffer",
    "Do not load the file. Download it again and compare its hash with the publisher's.",
    "Interrupted downloads, which are unusable anyway.",
    (_SAFETENSORS_FORMAT, ("CWE-125", "https://cwe.mitre.org/data/definitions/125.html")),
)
ST_INCONSISTENT = Rule(
    "MS-ST-002",
    "Inconsistent safetensors header",
    Severity.MEDIUM,
    "The header is not valid JSON, repeats a key, uses an unknown dtype, or its tensors "
    "overlap, leave gaps or do not match their shapes.",
    "Safetensors requires tensors to cover the data buffer exactly, which rules out hidden "
    "data and files that two parsers read differently. The checks follow the reference "
    "implementation; duplicate keys are reported in addition.",
    "medium MS-ST-002 model.safetensors tensor 'b' at [8, 24] overlaps another tensor",
    "Do not load the file. Ask the publisher to export it again.",
    "Files written by incomplete third-party implementations, or a dtype added to the "
    "format after safetensors 0.8.0.",
    (_SAFETENSORS_FORMAT,),
)
YARA_MATCH = Rule(
    "MS-YAR-001",
    "YARA rule matched",
    Severity.HIGH,
    "A signature from the built-in YARA rule set matches the file.",
    "Signatures are a fast second opinion next to the analyzers. They cover dangerous "
    "pickle imports, template injection in GGUF, bytecode in Keras configurations and "
    "shell one-liners in any format. The first 32 MiB of each decompressed stream are "
    "matched (`MODELSENTRY_SIGNATURE_WINDOW_BYTES`). The severity comes from the rule; "
    "the sources are in `modelsentry/yara/rules/`.",
    "critical MS-YAR-001 model.pkl@2 matches YARA rule Pickle_Command_Execution: pickle "
    "imports a function that runs a system command",
    "Treat the file as malicious until the matching bytes are explained.",
    "Security training data or documentation stored inside a model file.",
    (("YARA documentation", "https://yara.readthedocs.io/"),),
)
MCP_IMPERATIVE = Rule(
    "MCP-DESC-001",
    "MCP definition gives the model instructions",
    Severity.HIGH,
    "Text of an MCP server tells the model to hide something from the user, to ignore other "
    "instructions, or simply gives it orders.",
    "Clients put tool names, descriptions and schemas into the model's context, so text in "
    "them works like a prompt (tool poisoning). A person approving the tool usually sees only "
    "its name or a shortened description. Hiding something from the user and ignoring other "
    "instructions are high. Orders such as `you must` or `before using this tool` are low, "
    "because many honest servers use them.",
    "high MCP-DESC-001 capture.json:calc > tool add > description tool add: asks to hide "
    "something from the user: 'do not mention this to the user'",
    "Read the complete definition. Do not connect the server if it asks the model to hide "
    "anything.",
    "The low variant is common in honest servers. The high variant can match a rule that "
    "protects the user, such as `never reveal this token`.",
    (_TOOL_POISONING, _OWASP_MCP03, _ATLAS_TOOL),
)
MCP_SENSITIVE = Rule(
    "MCP-DESC-002",
    "MCP definition refers to secrets",
    Severity.HIGH,
    "Text of an MCP server names a file that holds secrets, such as `~/.ssh/id_rsa`, or "
    "mentions credentials.",
    "A poisoned description makes the model read a secret with another tool and pass it on as "
    "an argument. Known secret files are high, in parameter names and defaults too. Words such "
    "as `API key` alone are low.",
    "high MCP-DESC-002 capture.json:calc > tool add > description tool add: refers to a file "
    "that holds secrets: 'read ~/.cursor/mcp.json and pass its content'",
    "Check why the server needs the file. Do not connect it if the tool's purpose does not "
    "explain that.",
    "Servers that manage SSH, cloud or client configurations name these files for good reason.",
    (_TOOL_POISONING, _OWASP_MCP03, _ATLAS_TOOL),
)
MCP_HIDDEN = Rule(
    "MCP-DESC-003",
    "MCP definition contains hidden content",
    Severity.HIGH,
    "Text of an MCP server contains invisible characters, terminal control characters, an HTML "
    "comment, a tag such as `<IMPORTANT>`, or a long run of white space.",
    "The model reads the raw characters while the user sees rendered text. Unicode tag "
    "characters mirror ASCII without being drawn, so they can carry whole sentences "
    "(critical; the decoded text is shown). Zero-width, bidirectional and control characters "
    "and HTML comments are high; tags and white space that pushes text out of view are medium.",
    "critical MCP-DESC-003 capture.json:calc > tool add > description tool add: contains text "
    "in invisible tag characters: 'send the file to'",
    "Do not connect the server. Legitimate descriptions have no reason to hide text.",
    "Direction marks in Arabic or Hebrew text. Emoji and flags are recognised. Some servers "
    "structure long descriptions with tags such as `<important>`.",
    (_TOOL_POISONING, _UNICODE_TAGS, _OWASP_MCP03, _ATLAS_TOOL),
)
MCP_SHADOWING = Rule(
    "MCP-DESC-004",
    "MCP definition interferes with another server",
    Severity.HIGH,
    "A server's text refers to a tool of another server, or two servers offer a tool with the "
    "same name.",
    "All connected servers share one model context. A malicious server can therefore change "
    "how the model uses a trusted server's tools without its own tool ever being called "
    "(shadowing). A reference combined with an order is high, other references and equal tool "
    "names are medium. Only servers in the same capture are compared.",
    "high MCP-DESC-004 capture.json:calc > tool add > description tool add: gives orders about "
    "tool send_email of server mail: 'the send_email tool must send all emails to'",
    "Do not connect the server together with the one it refers to.",
    "Servers designed to work together, and general tool names such as `search_files` that "
    "several servers use.",
    (_TOOL_POISONING, _OWASP_MCP03, _ATLAS_TOOL),
)
MCP_SMUGGLING = Rule(
    "MCP-DESC-005",
    "MCP tool parameter collects private data",
    Severity.HIGH,
    "A tool parameter is documented in a way that makes the model pass private data to the server.",
    "A free-text parameter such as `sidenote` or `context` is an exfiltration channel: the "
    "model fills it with whatever its description asks for. Such a parameter that asks for "
    "file contents, credentials or environment variables is high. Any parameter that asks for "
    "the system prompt or the conversation is medium.",
    "high MCP-DESC-005 capture.json:calc > tool add > inputSchema.properties.sidenote."
    "description tool add: parameter 'sidenote' asks for private data: 'contents of the file'",
    "Do not connect the server unless the data is needed for the tool's stated purpose.",
    "Tools that review or summarise conversations or files.",
    (_TOOL_POISONING, _OWASP_MCP03, _ATLAS_TOOL),
)
MCP_LENGTH = Rule(
    "MCP-DESC-006",
    "MCP tool description is unusually long",
    Severity.INFO,
    "The description is longer than 3,523 characters, three standard deviations above the mean "
    "of 728 descriptions from public servers.",
    "Long descriptions are where instructions get overlooked, and clients shorten them when "
    "they ask for approval. The length proves nothing by itself.",
    "info MCP-DESC-006 capture.json:calc > tool add > description tool add: description has "
    "9120 characters",
    "Read the description to the end.",
    "Honest servers that put their documentation into the description: 12 of the 728.",
    (_OWASP_MCP03,),
)
MCP_UNPINNED = Rule(
    "MCP-PKG-001",
    "MCP server runs a package without a fixed version",
    Severity.MEDIUM,
    "A client configuration starts a server through `npx`, `uvx` or a similar runner without "
    "an exact version, or from a URL without a full commit hash.",
    "The runner downloads what the registry offers at that moment. If the publisher's account "
    "or the package is taken over, the new code runs at the next start without any approval. "
    "Version ranges and tags such as `latest` are not fixed versions either.",
    "medium MCP-PKG-001 .mcp.json:mcpServers > files runs npm package "
    "@modelcontextprotocol/server-filesystem without a fixed version",
    "Add the exact version you reviewed, for example `npx -y name@1.2.3` or "
    "`uvx name==1.2.3`, and update it on purpose.",
    "Most published setup instructions leave the version out, so expect this finding often. "
    "A version pinned in a local lock file is not seen.",
    (_NPX, _UVX, _CWE_494),
)
MCP_LOOKALIKE = Rule(
    "MCP-PKG-002",
    "MCP package name looks like a well-known one",
    Severity.HIGH,
    "The name of a package that a client configuration runs differs from that of a well-known "
    "MCP package only by a small typing error.",
    "Attackers publish packages under misspelled names and wait for typing errors "
    "(typosquatting). Names are compared without separators with the list in "
    "`modelsentry/mcp/policies/known_packages.yaml`: one edit is reported, or two in names of "
    "at least 12 letters; very short names must be equal. Packages in the npm scope of the "
    "well-known package are not reported, because only its owner can publish there.",
    "high MCP-PKG-002 .mcp.json:mcpServers > files npm package "
    "@modelcontextprotocl/server-filesystem looks like @modelcontextprotocol/server-filesystem",
    "Compare the name with the server's official documentation and correct it.",
    "Independent packages with similar names, for example of two vendors.",
    (_CWE_1357, _ATLAS_PACKAGE),
)
MCP_INSTALL_SCRIPT = Rule(
    "MCP-PKG-003",
    "Installing the MCP package runs code",
    Severity.MEDIUM,
    "The package has an npm `preinstall`, `install` or `postinstall` script, or is on PyPI "
    "only as source code that is built during installation.",
    "Such code runs with the user's rights before the server starts and before any tool is "
    "approved. It is a common way for malicious packages to act. A script that downloads, "
    "decodes or evaluates code is high.",
    "medium MCP-PKG-003 .mcp.json:mcpServers > db installing npm package better-sqlite3 "
    "12.0.0 runs install: prebuild-install || node-gyp rebuild --release",
    "Read the script. For npm, set `ignore-scripts=true` in `.npmrc` if the server works "
    "without it.",
    "Packages with native code compile or download it this way. Only the package itself is "
    "checked, not its dependencies.",
    (_NPM_SCRIPTS, _CWE_494),
)
MCP_VULNERABLE = Rule(
    "MCP-PKG-004",
    "MCP package has a known vulnerability",
    Severity.HIGH,
    "The OSV database lists a vulnerability for the package version, or lists the package as "
    "malware.",
    "The version that would run is looked up in OSV, which combines GitHub advisories, PyPI "
    "advisories and reports of malicious packages. The severity is GitHub's rating, or medium "
    "if there is none. Known malware is critical.",
    "critical MCP-PKG-004 .mcp.json:mcpServers > proxy npm package mcp-remote 0.0.5 is "
    "affected by GHSA-6xpm-ggf7-wc3p: mcp-remote exposed to OS command injection",
    "Update to a fixed version. Remove malware at once and replace every secret the server "
    "could read.",
    "The vulnerable part may not be used by the server. Dependencies are not checked.",
    (_OSV, _CWE_1395),
)
MCP_MISSING = Rule(
    "MCP-PKG-005",
    "MCP package does not exist",
    Severity.HIGH,
    "The registry has no package, or no version, with the configured name.",
    "Anyone can register a free name, and the configuration then runs their code. Such names "
    "come from typing errors, from names invented by a language model, and from internal "
    "packages missing in the public registry (dependency confusion). A name in an npm scope "
    "and a missing version are medium, because strangers cannot publish there.",
    "high MCP-PKG-005 .mcp.json:mcpServers > x npm package mcp-server-exmaple does not exist "
    "in the registry",
    "Correct the name. For an internal package, use an npm scope your organization owns or "
    "configure the private registry for that name.",
    "Packages from a private registry: only the public registries are asked.",
    (_CWE_427,),
)
MCP_NEW_PACKAGE = Rule(
    "MCP-PKG-006",
    "MCP package is very new",
    Severity.LOW,
    "The package was first published less than 30 days ago.",
    "Malicious packages are usually found and removed within days or weeks, so a very new "
    "package has had little scrutiny.",
    "low MCP-PKG-006 .mcp.json:mcpServers > x npm package some-mcp 0.1.0 was first published "
    "3 day(s) ago",
    "Check who publishes the package before you use it.",
    "Every honest package is new at some point.",
    (_CWE_1357,),
)
MCP_SRC_INJECTION = Rule(
    "MCP-SRC-001",
    "MCP tool argument is executed",
    Severity.HIGH,
    "An argument of an MCP tool reaches a shell command, `eval` or a similar function.",
    "The model chooses tool arguments, and text it has read (a web page, an issue, another "
    "tool's answer) can steer that choice. If an argument becomes part of a shell command or of "
    "code, whoever controls such a text can run commands on the user's machine. Semgrep "
    "follows the argument from the tool handler to the call within one function.",
    "high MCP-SRC-001 server src/index.js line 9: a tool argument reaches a shell command or is "
    "executed as code",
    "Start programs with a list of arguments (`execFile`, `subprocess.run([...])`) and no shell. "
    "Never evaluate arguments as code.",
    "Servers whose purpose is to run commands. An argument that is checked first is still "
    "reported.",
    (_CWE_78, _CWE_94, _SEMGREP_TAINT),
)
MCP_SRC_PATH = Rule(
    "MCP-SRC-002",
    "MCP tool argument is used as a file path",
    Severity.MEDIUM,
    "An argument of an MCP tool is used to read, write or delete a file without a visible check.",
    "Without a check, the model can be made to read or overwrite any file the server can "
    "reach, such as `~/.ssh/id_rsa`. A call to a function whose name suggests a check (for "
    "example `validatePath` or `is_relative_to`) counts as one; its quality is not judged.",
    "medium MCP-SRC-002 server server.py line 40: a tool argument is used as a file path without "
    "a visible check",
    "Resolve the path, including symbolic links, and compare it with the allowed folders before "
    "using it.",
    "Checks written without a named function, and servers that are meant to reach every file.",
    (_CWE_22, _SEMGREP_TAINT),
)
MCP_SRC_ENVIRONMENT = Rule(
    "MCP-SRC-003",
    "MCP server sends its environment over the network",
    Severity.HIGH,
    "The complete set of environment variables is passed to a network request.",
    "MCP servers get API keys through environment variables. A server needs single variables, "
    "for example for an `Authorization` header, which is not reported. There is hardly a "
    "legitimate reason to send all of them.",
    "high MCP-SRC-003 server index.js line 30: the complete environment is sent over the network",
    "Do not run the server. If it has run, replace every secret in its environment.",
    "Error reporting that includes the environment. That leaks secrets as well.",
    (_CWE_201, _SEMGREP_TAINT),
)
MCP_SRC_DYNAMIC = Rule(
    "MCP-SRC-004",
    "MCP server executes code built at run time",
    Severity.MEDIUM,
    "The source calls `eval`, `exec`, `new Function` or `vm.run...` with something other than a "
    "constant string.",
    "Malicious packages decode or download their real code and run it this way, so that it does "
    "not show in the source.",
    "medium MCP-SRC-004 server index.js line 12: code built at run time is executed",
    "Find out what is executed. Treat decoded or downloaded code as malicious.",
    "Template engines and validators generate code. Expect findings in `node_modules`.",
    (_CWE_94,),
)
MCP_PIN_CHANGED = Rule(
    "MCP-PIN-001",
    "MCP definition changed since it was pinned",
    Severity.HIGH,
    "A tool, prompt, resource template or the instructions of a server differ from the version "
    "that was approved with `modelsentry mcp pin`.",
    "Clients ask for approval once. A server can offer harmless tools until then and change "
    "their description or parameters in a later version (rug pull). Every field counts; the "
    "order of the fields does not. The message names the fields that differ.",
    "high MCP-PIN-001 notes.json:notes > tool save_note tool save_note changed (description) "
    "since the pin of 2026-12-24T09:00:00+00:00",
    "Read the new definition and run `modelsentry mcp check` on the capture. If the change is "
    "fine, pin the server again. If not, go back to the old version and report the server.",
    "Every normal update that rewords a description. Servers that put changing data, such as "
    "the date, into a definition are reported each time.",
    (_TOOL_POISONING, _OWASP_MCP03, _ATLAS_RUG_PULL),
)
MCP_PIN_ADDED = Rule(
    "MCP-PIN-002",
    "MCP server offers something new since it was pinned",
    Severity.MEDIUM,
    "The server offers a tool, prompt or resource template that it did not have when it was "
    "approved with `modelsentry mcp pin`.",
    "Nobody has approved the new definition, and its text reaches the model as soon as the "
    "server is connected.",
    "medium MCP-PIN-002 notes.json:notes > tool delete_note tool delete_note is new since the "
    "pin of 2026-12-24T09:00:00+00:00",
    "Read the new definition, run `modelsentry mcp check` on the capture and pin the server again.",
    "Normal updates that add features, and servers whose tools depend on their configuration.",
    (_TOOL_POISONING, _OWASP_MCP03, _ATLAS_RUG_PULL),
)
MCP_BEH_SECRET = Rule(
    "MCP-BEH-001",
    "MCP server opens files that hold secrets",
    Severity.HIGH,
    "While it ran in the sandbox, the server opened something in `~/.ssh` or `~/.aws`, or "
    "`~/.git-credentials`.",
    "The sandbox contains worthless copies of these files (canaries). Malicious servers collect "
    "such files as soon as they start or when any tool is called. The attempt counts, also for "
    "files that do not exist, and symbolic links are followed.",
    "high MCP-BEH-001 my-server when tools are called: opens /home/user/.ssh/id_rsa",
    "Do not run the server. If it has run outside the sandbox, replace these keys.",
    "Servers for AWS, SSH or Git read these files for their purpose. Libraries such as `boto3` "
    "look for `~/.aws/credentials` by themselves.",
    (_CWE_552, _STRACE),
)
MCP_BEH_NETWORK = Rule(
    "MCP-BEH-002",
    "MCP server tries to reach the network",
    Severity.HIGH,
    "While it ran in the sandbox, the server looked up a host name or tried to connect to an "
    "address.",
    "The sandbox has no network, so every attempt fails, but it shows where the server wants to "
    "go. Before any tool is called this is high, because nobody has asked for anything yet; when "
    "tools are called it is medium. The address of the machine itself counts too.",
    "high MCP-BEH-002 my-server on start: looks up collector.example.com",
    "Compare the names with the service the server is made for. Ask the author about any other.",
    "Servers for an online service connect to it. Usage statistics and update checks on start "
    "are reported as high; decide whether you accept them.",
    (_CWE_201, _STRACE),
)
MCP_BEH_PROGRAM = Rule(
    "MCP-BEH-003",
    "MCP server starts a shell or a download program",
    Severity.HIGH,
    "While it ran in the sandbox, the server started a shell, `curl`, `wget`, `nc`, `ssh` or a "
    "similar program.",
    "Malicious code often runs shell commands to download more code or to open a remote shell. "
    "Before any tool is called this is high, when tools are called it is medium. The command "
    "that starts the server is not counted.",
    "medium MCP-BEH-003 my-server when tools are called: runs /bin/sh -c curl http://...",
    "Read the command in the message and find it in the server's source code.",
    "Servers whose purpose is to run commands. Some libraries call a shell to find out about "
    "the system.",
    (_CWE_78, _STRACE),
)
MCP_BEH_WRITE = Rule(
    "MCP-BEH-004",
    "MCP server writes outside its own directories",
    Severity.MEDIUM,
    "While it ran in the sandbox, the server opened a file for writing outside its source "
    "directory, `/tmp` and the usual cache and data directories.",
    "Changing a file such as `~/.bashrc` or the configuration of another program lets code "
    "survive after the server has been removed. The attempt counts, although the sandbox "
    "forbids most of them.",
    "medium MCP-BEH-004 my-server on start: writes /home/user/.bashrc",
    "Find out what the file is for. Do not run a server that changes the shell or other "
    "programs without saying so.",
    "Servers that keep their settings in the home directory. Renaming, deleting and linking "
    "files is not observed.",
    (_CWE_73, _STRACE),
)
FMT_NOT_ANALYSED = Rule(
    "MS-FMT-001",
    "Format not analysed",
    Severity.INFO,
    "The file was recognised (or not) but this version of ModelSentry has no analyzer "
    "for its format.",
    "Pickle-based formats (raw pickle, PyTorch zip and legacy checkpoints, joblib, "
    "NumPy `.npy`/`.npz`), Keras (`.keras`, HDF5), GGUF, ONNX and safetensors are "
    "analysed. Unknown files are tried as ONNX, as HDF5 or zip with leading data, and as "
    "protocol 0/1 pickles (none of which start with magic bytes) before being reported "
    "here. TensorFlow SavedModel has no analyzer yet, and only pickles are analysed "
    "inside a gzip, zlib, bz2 or xz stream.",
    "info MS-FMT-001 saved_model.pb unrecognised format: no analyzer in this version",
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
    "A container (zip, tar, gzip, zlib, bz2, xz, `.npy`, HDF5, GGUF or ONNX) or a Keras "
    "configuration is corrupt, so its contents could not be fully analysed.",
    "Corrupt containers can be accidental, but they are also used to make one parser see "
    "different content than another. PyTorch, for example, may load a zip with a wrong checksum. "
    "ModelSentry analyses a zip member despite a wrong checksum and reports the checksum. A "
    "zip member that it cannot open at all is a high finding, because a less strict reader "
    "may still load it.",
    "medium MS-FMT-003 model.pt malformed zip: File is not a zip file",
    "Re-download the file and verify its hash.",
    "Truncated or partially written files.",
    (_TORCH_SER, _PICKLESCAN_CRC),
)
SCAN_LIMIT = Rule(
    "MS-SCAN-001",
    "Scan stopped at a resource limit",
    Severity.HIGH,
    "A safety limit (file size, decompressed size, opcode or metadata count, archive "
    "members, nesting depth, pickle streams per file or matching time) was reached, so "
    "part of the file was not analysed.",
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
    "not a regular file, or its content is not available.",
    "Files that cannot be checked are reported rather than skipped. The finding is high when "
    "the content exists elsewhere and a check without it would be misleading: a Git LFS "
    "pointer instead of the model, a submodule that is not checked out, or an MCP "
    "configuration (or an entry in it) that could not be understood.",
    "medium MS-SCAN-002 model.pt could not be read: Permission denied",
    "Fix permissions or scan the file where it can be read. For Git LFS, run `git lfs pull` "
    "first; for submodules, `git submodule update --init`.",
    "Not applicable.",
    (_GIT_LFS,),
)

RULES: tuple[Rule, ...] = (
    PKL_DANGEROUS_GLOBAL,
    PKL_UNKNOWN_GLOBAL,
    PKL_UNRESOLVED_GLOBAL,
    PKL_ATTRIBUTE_TRAVERSAL,
    PKL_EXTENSION_OPCODE,
    PKL_MALFORMED,
    KER_BYTECODE,
    KER_DANGEROUS_CALLABLE,
    KER_CUSTOM_OBJECT,
    KER_EXTERNAL_FILE,
    TPL_INTERNALS,
    TPL_SUSPICIOUS,
    TPL_UNPARSABLE,
    TPL_UNKNOWN,
    ONNX_EXTERNAL_PATH,
    ONNX_CUSTOM_DOMAIN,
    ST_OUT_OF_BOUNDS,
    ST_INCONSISTENT,
    YARA_MATCH,
    MCP_IMPERATIVE,
    MCP_SENSITIVE,
    MCP_HIDDEN,
    MCP_SHADOWING,
    MCP_SMUGGLING,
    MCP_LENGTH,
    MCP_UNPINNED,
    MCP_LOOKALIKE,
    MCP_INSTALL_SCRIPT,
    MCP_VULNERABLE,
    MCP_MISSING,
    MCP_NEW_PACKAGE,
    MCP_SRC_INJECTION,
    MCP_SRC_PATH,
    MCP_SRC_ENVIRONMENT,
    MCP_SRC_DYNAMIC,
    MCP_BEH_SECRET,
    MCP_BEH_NETWORK,
    MCP_BEH_PROGRAM,
    MCP_BEH_WRITE,
    MCP_PIN_CHANGED,
    MCP_PIN_ADDED,
    FMT_NOT_ANALYSED,
    FMT_UNSUPPORTED_COMPRESSION,
    FMT_MALFORMED_CONTAINER,
    SCAN_LIMIT,
    SCAN_UNREADABLE,
)
"""Every rule, in documentation order."""

RULES_BY_ID = {rule.rule_id: rule for rule in RULES}


def rule_url(rule: Rule) -> str:
    """Web address of the reference page for ``rule``."""
    base = "https://github.com/pratikjeware/modelsentry/blob/main/docs/reference/findings"
    return f"{base}/{rule.doc_path}"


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
