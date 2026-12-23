/*
  Dangerous imports in pickle streams.

  Protocols 0-3 spell an import as GLOBAL ("c" module "\n" name "\n"), protocol 4+ as
  two SHORT_BINUNICODE strings (8C, one length byte, text), each usually followed by
  MEMOIZE (94), then STACK_GLOBAL (93). Every pattern contains the whole import, so
  words such as "subprocess" in a tokenizer vocabulary do not match.
*/

rule Pickle_Command_Execution
{
  meta:
    author = "Pratik Jeware"
    description = "pickle imports a function that runs a system command"
    severity = "critical"
    reference = "https://docs.python.org/3/library/pickle.html"
  strings:
    $global = /[ci](os|posix|nt)\n(system|popen|exec[lv]p?e?|spawn[lv]p?e?)\n/
    $global_sub = /[ci]subprocess\n(Popen|call|run|check_call|check_output|getoutput|getstatusoutput)\n/
    $global_pty = /[ci]pty\nspawn\n/
    $stack = /\x8c.(os|posix|nt)\x94?\x8c.(system|popen|exec[lv]p?e?|spawn[lv]p?e?)\x94?\x93/s
    $stack_sub = /\x8c\x0asubprocess\x94?\x8c.(Popen|call|run|check_call|check_output|getoutput|getstatusoutput)\x94?\x93/s
    $stack_pty = /\x8c\x03pty\x94?\x8c\x05spawn\x94?\x93/
  condition:
    any of them
}

rule Pickle_Dynamic_Code
{
  meta:
    author = "Pratik Jeware"
    description = "pickle imports a function that evaluates Python code"
    severity = "critical"
    reference = "https://docs.python.org/3/library/pickle.html"
  strings:
    $global = /[ci](__builtin__|builtins)\n(eval|exec|compile|execfile|__import__)\n/
    $stack = /\x8c.(__builtin__|builtins)\x94?\x8c.(eval|exec|compile|execfile|__import__)\x94?\x93/s
  condition:
    any of them
}
