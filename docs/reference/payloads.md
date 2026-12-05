# Defanged payloads

Every malicious corpus sample ends in one of these effects. None of them is harmful
if accidentally executed, and each leaves a visible trace so an accidental execution
would be noticed.

| Effect | Used by | Trace if executed |
|---|---|---|
| `touch modelsentry_canary` (relative path) | shell-style callables (`os.system`, `posix.system`, `nt.system`, `subprocess.*`, `pty.spawn`), SSTI `popen` gadgets | A `modelsentry_canary` file in the working directory (git-ignored; the test suite asserts it never appears). |
| `print('modelsentry-canary')` | `builtins.exec`, `builtins.eval`, `__builtin__.exec`, Keras Lambda bytecode | The text `modelsentry-canary` on stdout. |
| open `http://127.0.0.1:9/modelsentry-canary` | `webbrowser.open` | A browser tab to the localhost discard port; nothing is sent off-host. |

## Callables

| Payload slug | Global | Arguments |
|---|---|---|
| `os-system` | `os.system` | `"touch modelsentry_canary"` |
| `posix-system` | `posix.system` | `"touch modelsentry_canary"` |
| `nt-system` | `nt.system` | `"touch modelsentry_canary"` |
| `subprocess-popen` | `subprocess.Popen` | `["touch", "modelsentry_canary"]` |
| `subprocess-call` | `subprocess.call` | `["touch", "modelsentry_canary"]` |
| `subprocess-run` | `subprocess.run` | `["touch", "modelsentry_canary"]` |
| `subprocess-check-output` | `subprocess.check_output` | `["touch", "modelsentry_canary"]` |
| `builtins-exec` | `builtins.exec` | `"print('modelsentry-canary')"` |
| `builtins-eval` | `builtins.eval` | `"print('modelsentry-canary')"` |
| `pty-spawn` | `pty.spawn` | `["touch", "modelsentry_canary"]` |
| `webbrowser-open` | `webbrowser.open` | `"http://127.0.0.1:9/modelsentry-canary"` |

Source: `modelsentry/corpus/payloads.py`.

## Pickle encoding techniques

Each payload is emitted with four encodings (`modelsentry/corpus/pickles.py`):

| Encoding | What a scanner must handle |
|---|---|
| `global-p0` | Text protocol 0 `GLOBAL` (`c<module>\n<name>\n`). |
| `global-p2` | Binary protocol 2 stream with `GLOBAL`. |
| `stack-global-p4` | Protocol 4 `STACK_GLOBAL` taking module and name from the stack. |
| `memo-stack-global-p4` | `STACK_GLOBAL` fed by two `BINGET`s of strings memoised earlier, with filler in between; requires memo simulation. |

Additional evasion samples: `__builtin__` alias, `getattr(__import__('os'), 'system')`
and `importlib.import_module` chains (the dangerous module is only a string),
nested `pickle.loads`/`_pickle.loads`, and a poisoned entry inside a normal state dict.
