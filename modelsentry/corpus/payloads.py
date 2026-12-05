"""Catalogue of defanged payloads embedded in malicious corpus samples.

Each payload names a callable that real-world malicious pickles use (see
README section 6.1 denylist) but passes only a harmless canary argument:

* shell-style callables run ``touch modelsentry_canary`` (relative path, so an
  accidental execution leaves an obvious marker file in the working directory);
* code-evaluation callables run ``print('modelsentry-canary')``;
* ``webbrowser.open`` targets the localhost discard port.

No real command, credential or network endpoint ever appears in the corpus.
"""

from dataclasses import dataclass

from modelsentry.corpus.pickle_asm import PickleValue

CANARY_FILE = "modelsentry_canary"
CANARY_TEXT = "modelsentry-canary"
CANARY_SHELL = f"touch {CANARY_FILE}"
CANARY_ARGV: list[PickleValue] = ["touch", CANARY_FILE]
CANARY_CODE = f"print('{CANARY_TEXT}')"
CANARY_URL = f"http://127.0.0.1:9/{CANARY_TEXT}"


@dataclass(frozen=True, slots=True)
class Payload:
    """A dangerous callable invoked with a defanged argument tuple.

    Attributes:
        slug: Short identifier used in sample IDs and file names.
        module: Module part of the global the pickle imports.
        name: Attribute part of the global the pickle imports.
        args: Positional arguments passed to the callable by ``REDUCE``.
    """

    slug: str
    module: str
    name: str
    args: tuple[PickleValue, ...]

    @property
    def qualified_name(self) -> str:
        """The ``module.name`` the pickle resolves."""
        return f"{self.module}.{self.name}"


PAYLOADS: tuple[Payload, ...] = (
    Payload("os-system", "os", "system", (CANARY_SHELL,)),
    Payload("posix-system", "posix", "system", (CANARY_SHELL,)),
    Payload("nt-system", "nt", "system", (CANARY_SHELL,)),
    Payload("subprocess-popen", "subprocess", "Popen", (CANARY_ARGV,)),
    Payload("subprocess-call", "subprocess", "call", (CANARY_ARGV,)),
    Payload("subprocess-run", "subprocess", "run", (CANARY_ARGV,)),
    Payload("subprocess-check-output", "subprocess", "check_output", (CANARY_ARGV,)),
    Payload("builtins-exec", "builtins", "exec", (CANARY_CODE,)),
    Payload("builtins-eval", "builtins", "eval", (CANARY_CODE,)),
    Payload("pty-spawn", "pty", "spawn", (CANARY_ARGV,)),
    Payload("webbrowser-open", "webbrowser", "open", (CANARY_URL,)),
)
"""Payloads combined with every pickle encoding technique."""

PAYLOADS_BY_SLUG = {payload.slug: payload for payload in PAYLOADS}
