/*
  Server-side template injection in GGUF chat templates (CVE-2024-34359).
*/

rule GGUF_Template_Python_Internals
{
  meta:
    author = "Pratik Jeware"
    description = "GGUF chat template expression reaches Python internals"
    severity = "high"
    reference = "https://nvd.nist.gov/vuln/detail/CVE-2024-34359"
  strings:
    $key = "tokenizer.chat_template"
    $dunder = /\{[\{%][^\}]{0,400}__(class|mro|bases?|subclasses|globals|builtins|init|import)__/
  condition:
    uint32(0) == 0x46554747 and $key and $dunder
}
