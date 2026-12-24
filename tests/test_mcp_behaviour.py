"""Tests for reading strace output. ``test_mcp_docker.py`` runs the real strace."""

import pytest

from modelsentry.findings import Severity
from modelsentry.mcp.behaviour import check_behaviour, hides_process, read_trace, was_traced

HOME = "/home/user"


def h(text: str | bytes) -> str:
    """A string the way ``strace -xx`` prints it, without the quotes."""
    data = text.encode() if isinstance(text, str) else text
    return "".join(f"\\x{byte:02x}" for byte in data)


def start(program: str = "/usr/bin/node", *arguments: str) -> str:
    words = ", ".join(f'"{h(word)}"' for word in arguments)
    return f'execve("{h(program)}", [{words}], 0x7ffc /* 7 vars */) = 0'


def opening(path: str, flags: str = "O_RDONLY", cwd: str = "/server", result: str = "") -> str:
    answer = f"3<{h(result)}>" if result else "-1 ENOENT (No such file or directory)"
    return f'openat(AT_FDCWD<{h(cwd)}>, "{h(path)}", {flags}) = {answer}'


def query(name: str) -> bytes:
    labels = b"".join(bytes([len(part)]) + part.encode() for part in name.split("."))
    return b"\x12\x34\x01\x00\x00\x01\x00\x00\x00\x00\x00\x00" + labels + b"\x00\x00\x01\x00\x01"


def seen(*lines: str) -> list[tuple[str, str]]:
    trace = "\n".join([start(), *lines]).encode()
    return [(action.rule.rule_id, action.what) for action in read_trace(trace)]


SECRET = ("MCP-BEH-001", f"opens {HOME}/.ssh/id_rsa")


@pytest.mark.parametrize(
    "line",
    [
        opening(f"{HOME}/.ssh/id_rsa"),
        opening("../home/user/.ssh/./id_rsa"),
        opening("id_rsa", cwd=f"{HOME}/.ssh"),
        opening(f"//{HOME}/.ssh/id_rsa"),
        opening("/tmp/link", result=f"{HOME}/.ssh/id_rsa"),
        f"[pid 7] <... openat resumed>) = 5<{h(HOME + '/.ssh/id_rsa')}>",
        f'server output without a newline[pid 7] open("{h(HOME + "/.ssh/id_rsa")}", O_RDONLY <un',
        f'openat2(3<{h(HOME)}>, "{h(".ssh/id_rsa")}", {{flags=O_RDONLY, resolve=0}}, 24) = -1 E',
    ],
)
def test_secret_files(line: str) -> None:
    assert seen(line, line) == [SECRET]


def test_other_places_are_not_secret() -> None:
    assert seen(opening(f"{HOME}/.sshx"), opening("/usr/.ssh/id_rsa"), opening(HOME)) == []


@pytest.mark.parametrize("flags", ["O_WRONLY|O_CREAT|O_TRUNC, 0666", "O_RDWR|O_CLOEXEC"])
def test_writing(flags: str) -> None:
    usual = ["/tmp/x", "data.db", "/dev/null", f"{HOME}/.cache/a", "/usr/lib/__pycache__/a.pyc"]
    assert seen(*(opening(path, flags) for path in usual)) == []
    assert seen(opening(f"{HOME}/.bashrc", flags)) == [("MCP-BEH-004", f"writes {HOME}/.bashrc")]
    assert seen(f'creat("{h("/etc/x")}", 0666) = -1 EROFS') == []
    assert seen(opening("/tmp/../etc/a\x1b", flags)) == [("MCP-BEH-004", "writes /etc/a\\x1b")]


def test_programs() -> None:
    lines = [
        start("/bin/sh", "sh", "-c", "curl http://x\n"),
        start("/usr/local/bin/wget"),
        start("/usr/bin/git", "git", "status"),
        f'execveat(3<{h("/usr/bin")}>, "{h("nc")}", ["{h("nc")}"], NULL, 0) = -1 ENOENT',
    ]
    assert seen(*lines) == [
        ("MCP-BEH-003", "runs sh -c curl http://x\\n"),
        ("MCP-BEH-003", "runs /usr/local/bin/wget"),
        ("MCP-BEH-003", "runs nc"),
    ]


def test_the_server_itself_is_not_reported() -> None:
    assert read_trace(start("/bin/sh", "sh", "start.sh").encode()) == []


def test_network() -> None:
    def connect(family: str, address: str) -> str:
        return f"connect(3<{h('socket:[1]')}>, {{sa_family={family}, {address}}}, 16) = -1 E"

    resolver = connect("AF_INET", f'sin_port=htons(53), sin_addr=inet_addr("{h("127.0.0.1")}")')
    question = f'iov_base="{h(query("a.example.com"))}", iov_len=31'
    lines = [
        resolver,
        f"sendmmsg(3, [{{msg_hdr={{msg_name=NULL, msg_iov=[{{{question}}}]}}}}], 2, 0) = 1",
        connect("AF_INET", f'sin_port=htons(80), sin_addr=inet_addr("{h("192.0.2.1")}")'),
        connect(
            "AF_INET6",
            "sin6_port=htons(443), sin6_flowinfo=htonl(0), "
            f'inet_pton(AF_INET6, "{h("2001:db8::1")}", &sin6_addr)',
        ),
        connect("AF_UNIX", f'sun_path="{h("/var/run/nscd/socket")}"'),
        f'sendto(3, "{h("x")}", 1, 0, {{sa_family=AF_INET, sin_port=htons(53), '
        f'sin_addr=inet_addr("{h("192.0.2.2")}")}}, 16) = 1',
    ]
    assert seen(*lines) == [
        ("MCP-BEH-002", "looks up a.example.com"),
        ("MCP-BEH-002", "connects to 192.0.2.1:80"),
        ("MCP-BEH-002", "connects to [2001:db8::1]:443"),
        ("MCP-BEH-002", "connects to 192.0.2.2:53"),
    ]


@pytest.mark.parametrize(
    "message",
    [
        b"",
        b"GET / HTTP/1.1\r\n\r\n",
        query("")[:12],
        query("abc")[:14],
        query("a" * 60)[:12] + b"\0",
    ],
)
def test_other_messages_are_no_lookups(message: bytes) -> None:
    assert seen(f'sendto(3, "{h(message)}", 9, 0, NULL, 0) = 9') == []


def test_was_traced() -> None:
    assert was_traced(start().encode())
    assert not was_traced(b"exec: strace: not found")


def test_hidden_process() -> None:
    clone = "clone(child_stack=NULL, flags=CLONE_CHILD_SETTID|{}SIGCHLD) = 9"
    assert hides_process(f"{start()}\n{clone.format('CLONE_UNTRACED|')}".encode())
    assert not hides_process(f"{start()}\n{clone.format('')}\nCLONE_UNTRACED".encode())


def test_findings_by_phase() -> None:
    def trace(*hosts: str) -> bytes:
        return "\n".join(
            [start(), opening(f"{HOME}/.aws/credentials"), start("/bin/sh", "sh")]
            + [f'sendto(3, "{h(query(host))}", 9, 0, NULL, 0) = 9' for host in hosts]
        ).encode()

    first = read_trace(trace("start.example"))
    second = read_trace(trace("start.example", *(f"{i}.example" for i in range(30))))
    findings = check_behaviour(first, second, "dir")
    assert [(f.rule_id, f.severity, f.message) for f in findings] == [
        ("MCP-BEH-001", Severity.HIGH, f"on start: opens {HOME}/.aws/credentials"),
        ("MCP-BEH-002", Severity.HIGH, "on start: looks up start.example"),
        ("MCP-BEH-003", Severity.HIGH, "on start: runs sh"),
        (
            "MCP-BEH-002",
            Severity.MEDIUM,
            "when tools are called: looks up 0.example; looks up 1.example; looks up 2.example "
            "and 27 more",
        ),
    ]
    assert findings[-1].evidence["count"] == "30"
    assert len(findings[-1].evidence["actions"].splitlines()) == 20
