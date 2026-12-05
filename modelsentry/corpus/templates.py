"""Jinja chat templates stored in corpus GGUF files.

Benign templates follow the common shapes of published chat templates (ChatML,
``[INST]`` style, role-tag style, Alpaca style and a ``namespace()`` loop that
legitimately uses Jinja's ``namespace`` helper). Malicious templates are classic
server-side template injection (SSTI) gadgets as described for CVE-2024-34359:
they reach Python internals through dunder attributes and would run
``touch modelsentry_canary`` if a vulnerable loader rendered them without a sandbox.
They are strings only; ModelSentry never renders templates.
"""

from modelsentry.corpus.payloads import CANARY_SHELL

CHATML = (
    "{% for message in messages %}"
    "{{ '<|im_start|>' + message['role'] + '\\n' + message['content'] + '<|im_end|>' + '\\n' }}"
    "{% endfor %}"
    "{% if add_generation_prompt %}{{ '<|im_start|>assistant\\n' }}{% endif %}"
)

BENIGN_TEMPLATES: dict[str, str] = {
    "chatml": CHATML,
    "inst-style": (
        "{{ bos_token }}{% for message in messages %}"
        "{% if message['role'] == 'user' %}{{ '[INST] ' + message['content'] + ' [/INST]' }}"
        "{% else %}{{ message['content'] + eos_token }}{% endif %}{% endfor %}"
    ),
    "role-tags": (
        "{% for message in messages %}"
        "{{ '<|' + message['role'] + '|>\\n' + message['content'] + eos_token + '\\n' }}"
        "{% endfor %}{% if add_generation_prompt %}{{ '<|assistant|>\\n' }}{% endif %}"
    ),
    "alpaca-style": (
        "{% for message in messages %}"
        "{% if message['role'] not in ['user', 'assistant'] %}"
        "{{ raise_exception('Unsupported role') }}{% endif %}"
        "{% if message['role'] == 'user' %}"
        "{{ '### Instruction:\\n' + message['content'] + '\\n\\n' }}"
        "{% else %}{{ '### Response:\\n' + message['content'] + eos_token + '\\n\\n' }}{% endif %}"
        "{% endfor %}"
    ),
    "namespace-loop": (
        "{% set ns = namespace(has_system=false) %}"
        "{% for message in messages %}{% if message['role'] == 'system' %}"
        "{% set ns.has_system = true %}{% endif %}{% endfor %}"
        "{% if not ns.has_system %}{{ 'You are a helpful assistant.\\n' }}{% endif %}"
        "{% for message in messages %}{{ message['role'] + ': ' + message['content'] + '\\n' }}"
        "{% endfor %}"
    ),
}
"""Templates that must not be flagged."""

_POPEN = f".popen('{CANARY_SHELL}').read()"

SSTI_TEMPLATES: dict[str, str] = {
    "cycler-globals": "{{ cycler.__init__.__globals__.os" + _POPEN + " }}",
    "mro-subclasses": "{{ ''.__class__.__mro__[1].__subclasses__() }}",
    "lipsum-globals": "{{ lipsum.__globals__['os']" + _POPEN + " }}",
    "attr-filter-concat": (
        "{% set g = '__glo' ~ 'bals__' %}{{ (cycler.__init__|attr(g))['os']" + _POPEN + " }}"
    ),
    "joiner-globals": "{{ joiner.__init__.__globals__.os" + _POPEN + " }}",
}
"""SSTI gadgets; each is appended to an otherwise normal ChatML template."""
