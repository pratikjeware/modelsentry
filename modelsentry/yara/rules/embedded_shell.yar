/*
  Shell and downloader one-liners that have no place in a model file. The patterns are
  whole commands, not words, so tokenizer vocabularies do not match.
*/

rule Embedded_Reverse_Shell
{
  meta:
    author = "Pratik Jeware"
    description = "file contains a reverse shell command"
    severity = "critical"
    reference = "https://attack.mitre.org/techniques/T1059/004/"
  strings:
    $dev_tcp = /\/dev\/(tcp|udp)\/[A-Za-z0-9.\-]{4,253}\/[0-9]{1,5}/
    $netcat = /\bn(c|cat)\s{1,4}(-[a-z]{1,8}\s{1,4}){0,4}-[a-z]{0,4}e\s{1,4}\/bin\/(ba|da|z)?sh/
    $python = /os\.dup2\(\s{0,4}\w{1,32}\.fileno\(\)\s{0,4},\s{0,4}[012]\s{0,4}\)/
  condition:
    any of them
}

rule Embedded_Download_And_Execute
{
  meta:
    author = "Pratik Jeware"
    description = "file contains a command that downloads and runs a script"
    severity = "high"
    reference = "https://attack.mitre.org/techniques/T1105/"
  strings:
    $pipe = /\b(curl|wget)\s[^\n\x00|]{0,200}https?:\/\/[^\n\x00|]{4,300}\|\s{0,4}(sudo\s{1,4})?(ba|da|z)?sh\b/
    $powershell = /powershell(\.exe)?\s[^\n\x00]{0,100}-e(nc|ncodedcommand)?\s{1,4}[A-Za-z0-9+\/=]{40}/ nocase
  condition:
    any of them
}
