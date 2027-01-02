"""0.35: allowlisted executables are checked at the argument level too."""

from __future__ import annotations

import shutil
import sys
from pathlib import Path

import pytest

from opentine.policies import ShellPolicy
from opentine.tools import _shell_args, shell


def _policy(tmp_path, *names):
    return ShellPolicy(enabled=True, executables=names, cwd_root=str(tmp_path))


@pytest.fixture
def ws(tmp_path, monkeypatch):
    monkeypatch.chdir(tmp_path)
    (tmp_path / "a.txt").write_text("hello\n")
    return tmp_path


@pytest.mark.parametrize(
    "command",
    [
        "find . -exec touch pwned ;",
        "find . -execdir touch pwned ;",
        "find . -delete",
        "find . -fprint out",
    ],
)
def test_find_cannot_run_or_delete(ws, command):
    out = shell.run(command, policy=_policy(ws, "find"))
    assert out.startswith("Error:")
    assert not (ws / "pwned").exists() and (ws / "a.txt").exists()


@pytest.mark.parametrize(
    "command",
    [
        "sed -i s/hello/bye/ a.txt",
        "sed -ni p a.txt",
        "sed --in-place=.bak s/x/y/ a.txt",
        "sed 1e\\ touch\\ pwned a.txt",
        pytest.param(
            "sed s/hello/touch\\ pwned/e a.txt",
            marks=pytest.mark.skipif(sys.platform == "win32", reason="posix shell quoting"),
        ),
        "sed s/hello/date/e a.txt",
        "sed s/x/y/w\\ out a.txt",
        "sed -n 1w\\ out a.txt",
    ],
)
def test_sed_cannot_execute_or_write(ws, command):
    out = shell.run(command, policy=_policy(ws, "sed"))
    assert out.startswith("Error:"), out
    assert (ws / "a.txt").read_text().strip() == "hello"
    assert not (ws / "pwned").exists() and not (ws / "out").exists()


@pytest.mark.parametrize(
    "command",
    [
        "tar --to-command=sh -xf x.tar",
        "tar --checkpoint=1 --checkpoint-action=exec=sh -cf x.tar a.txt",
        "tar -I sh -cf x.tar a.txt",
        "tar --use-compress-program=sh -cf x.tar a.txt",
    ],
)
def test_tar_cannot_run_commands(ws, command):
    assert shell.run(command, policy=_policy(ws, "tar")).startswith("Error:")


@pytest.mark.parametrize("command", [
    "sort -S1k --compress-program=./x a.txt", "sort --co ./x a.txt", "split --filter=./x a.txt",
    "split --f ./x a.txt", "rg --pre ./x p", "sed --i s/a/b/ a.txt",
])  # fmt: skip
def test_options_that_name_a_program_are_refused(ws, command):
    out = shell.run(command, policy=_policy(ws, command.split()[0]))
    assert out.startswith("Error:") and "is refused" in out


@pytest.mark.parametrize("command", [
    "sort -o../f a.txt", "sort -uo../f a.txt", "tar -xf x.tar -C../", "tar -C/ -xf x.tar",
    "cp -t.. a.txt", "grep -f../s a.txt", "grep -cf/etc/passwd a.txt", "date -f../s",
    "sort -T/tmp a.txt", "sort -o./../f a.txt", "sed -f../s a.txt", "tar -C ../ -xf x.tar",
])  # fmt: skip
def test_a_path_attached_to_a_short_option_stays_in_the_root(ws, command):
    out = shell.run(command, policy=_policy(ws, command.split()[0]))
    assert "escapes shell policy root" in out


@pytest.mark.parametrize("command", [
    "cut -d/ -f1 a.txt", "sort -t/ -k2 a.txt", "grep -e/x a.txt", "awk -F/ {print} a.txt",
    "sort -o./out.txt a.txt", "tar -xvf x.tar", "head -n10 a.txt", "ls -la", "sort -S1k a.txt",
])  # fmt: skip
def test_text_and_inside_values_are_still_accepted(ws, command):
    assert _shell_args.refusal(command.split(), root=ws.resolve(), cwd=ws.resolve()) is None


@pytest.mark.parametrize("wrapper", ["xargs", "env", "nice", "timeout", "sh"])
def test_program_runners_are_refused(ws, wrapper):
    out = shell.run(f"{wrapper} touch pwned", policy=_policy(ws, wrapper))
    assert out.startswith("Error:")
    assert not (ws / "pwned").exists()


@pytest.mark.parametrize(
    "command",
    ["cat /etc/passwd", "cat ../secret", "cat --file=/etc/passwd", "cat ~/x"],
)
def test_path_arguments_stay_inside_workspace(ws, command):
    out = shell.run(command, policy=_policy(ws, "cat"))
    assert "escapes shell policy root" in out


def test_symlink_out_of_workspace_is_refused(ws, tmp_path_factory):
    outside = tmp_path_factory.mktemp("outside") / "secret"
    outside.write_text("secret")
    (ws / "link").symlink_to(outside)
    out = shell.run("cat link", policy=_policy(ws, "cat"))
    assert "escapes shell policy root" in out


@pytest.mark.parametrize("command", [
    "sort -olink/out a.txt", "sort -o link/out a.txt", "sort --output=link/out a.txt",
    "tar -xf x.tar -Clink", "tar -xvClink -f x.tar", "tar xfC x.tar link/sub",
    "cp -tlink a.txt", "cp a.txt link/new", "cp a.txt link/new/deeper",
    "split a.txt link/part", "cat link/secret", "cat ./link/secret", "cat sub/../link/secret",
    "dd if=a.txt of=link/new", "dd if=a.txt of=../new", "dd if=../secret", "dd if=/etc/passwd",
    "dd if=~/x", "tar --index-file=link/new -tf x.tar",
])  # fmt: skip
def test_a_path_below_a_link_or_in_an_operand_stays_inside(ws, tmp_path_factory, command):
    outside = tmp_path_factory.mktemp("outside")
    (ws / "sub").mkdir()
    (ws / "link").symlink_to(outside, target_is_directory=True)
    reason = _shell_args.refusal(command.split(), root=ws.resolve(), cwd=ws.resolve())
    assert reason and "escapes" in reason


@pytest.mark.parametrize("command", [
    "cat in/a.txt", "sort -oin/out a.txt", "dd if=a.txt of=in/new bs=1k", "sort -osub/out a.txt",
    "grep a=b a.txt", "tar -Cin -xf x.tar",
])  # fmt: skip
def test_a_link_and_an_operand_inside_the_root_are_accepted(ws, command):
    (ws / "sub").mkdir()
    (ws / "in").symlink_to(ws / "sub", target_is_directory=True)
    assert _shell_args.refusal(command.split(), root=ws.resolve(), cwd=ws.resolve()) is None


@pytest.mark.skipif(shutil.which("sed") is None, reason="needs sed")
def test_ordinary_use_still_works(ws):
    (ws / "sub").mkdir()
    assert shell.run("cat a.txt", policy=_policy(ws, "cat")).strip() == "hello"
    assert "hello" in shell.run("cat sub/../a.txt", policy=_policy(ws, "cat"))
    assert shell.run("sed s/hello/bye/ a.txt", policy=_policy(ws, "sed")).strip() == "bye"
    if sys.platform != "win32":  # Windows' own FIND.EXE shadows GNU find on PATH
        assert "a.txt" in shell.run("find . -name *.txt", policy=_policy(ws, "find"))
    assert shell.run("python3 -c print(1)", policy=_policy(ws, "python3")).strip() == "1"


@pytest.mark.parametrize(
    "command",
    [
        "sed -ee date x.txt",
        "sed -n -e1e x.txt",
        "sed --expression=1e x.txt",
        "sed --expr=1e x.txt",
        "tar --use-compress=sh -cf o.tar x.txt",
        "tar --to-com=sh -xf o.tar",
        "tar cIf sh o.tar x.txt",
        "tar --rmt-command=sh -cf o.tar x.txt",
    ],
)
def test_abbreviated_attached_and_old_style_options_are_refused(command):
    from opentine.tools._shell_args import refusal

    parts = command.split()
    assert refusal(parts, root=Path.cwd(), cwd=Path.cwd()) is not None


def test_rooted_paths_without_a_drive_count_as_escapes(ws):
    from opentine.tools._shell_args import _escapes

    assert _escapes("/etc/passwd", ws, ws)
    assert _escapes("/etc/passwd", ws, ws)
    if sys.platform == "win32":
        assert _escapes("\\Windows\\win.ini", ws, ws)


def test_drive_less_rooted_paths_escape_under_windows_rules(ws, monkeypatch):
    from pathlib import PureWindowsPath

    from opentine.tools import _shell_args

    class _WinPath(PureWindowsPath):  # Windows path rules on any runner
        def is_symlink(self):
            return False

        def resolve(self):
            raise ValueError("not resolvable off Windows")

    assert not _WinPath("\\Windows\\win.ini").is_absolute()
    monkeypatch.setattr(_shell_args, "Path", _WinPath)
    # root and cwd are Windows paths too: joining a PosixPath with a Windows
    # path keeps POSIX rules on Python 3.11.
    win_ws = _WinPath("C:\\ws")
    assert _shell_args._escapes("\\Windows\\win.ini", win_ws, win_ws)
    assert not _shell_args._escapes("sub\\a.txt", win_ws, win_ws)


@pytest.mark.parametrize(
    "script",
    [
        r"\,x,e ./prog",
        r"\%[%]%,$ w out",
        "1,/b/e ./prog",
        r"/a\/b/e ./prog",
        "/[/]/Ie ./prog",
        "ba e ./prog",
        "q5;e",
        "a text\ne ./prog",
        "s/[/]/x/e",
        r"\,s,s,a,b,2gw out",
        "!r ../x",
    ],
)
def test_a_sed_command_after_any_address_is_seen(ws, script):
    why = _shell_args.refusal(["sed", "-n", script, "a.txt"], root=ws.resolve(), cwd=ws.resolve())
    assert why is not None and "executes or writes" in why


@pytest.mark.parametrize(
    "script",
    [
        r"1,\,x,d",
        r"s,a\,b,x,g",
        "1,/b/p",
        "y/abe/xyz/",
        ":a;N;$!ba;s/x/y/",
        "1,3!{p;=}",
        "$a the end\\\n, yes",
        "# e ./prog",
        "0~2d;l 3;q5",
    ],
)
def test_ordinary_sed_scripts_are_accepted(ws, script):
    root = ws.resolve()
    assert _shell_args.refusal(["sed", "-n", script, "a.txt"], root=root, cwd=root) is None


@pytest.mark.parametrize("command", [
    "sed -f s.sed a.txt", "sed -nf s.sed a.txt", "sed -fs.sed a.txt", "sed --file=s.sed a.txt",
    "sed --fi s.sed a.txt", "zip x.zip a.txt -T -TT./prog", "zip -qTT ./prog x.zip a.txt",
])  # fmt: skip
def test_script_files_and_attached_test_commands_are_refused(ws, command):
    out = shell.run(command, policy=_policy(ws, command.split()[0]))
    assert out.startswith("Error:") and "is refused" in out


@pytest.mark.parametrize("command", [
    "sed -ne s/f/x/p a.txt", "sed -es/a/f/ a.txt", "sed -E --follow-symlinks p a.txt",
    "zip -T x.zip a.txt", "zip -r x.zip TT",
])  # fmt: skip
def test_options_that_only_look_alike_are_accepted(ws, command):
    root = ws.resolve()
    assert _shell_args.refusal(command.split(), root=root, cwd=root) is None


@pytest.mark.parametrize("name", [
    "new.txt", "news.md", "network.json", "header.html", "general.log", "generated.py",
    "default.conf", "dev.txt", "person.csv", "group.txt", "graph.json", "prices.csv", "draft.md",
    "get.py", "hello.txt", "deploy/witness/Containerfile", "l.txt", "quiet.env",
    "EVENTS.md", "Editor.java", "Element.tsx", "ErrorBoundary.jsx", "Exports.ts", "README.md",
    "web/index.html", "Window.py", "e2e.py", "r", "src/Editor.java",
])  # fmt: skip
@pytest.mark.parametrize("script", ["1p", "-e 1p", "-ne1p", "--expression=1p", "-E -e 1p"])
def test_a_file_name_is_not_read_as_a_sed_script(ws, script, name):
    parts, root = ["sed", *script.split(), name], ws.resolve()
    assert _shell_args.refusal(parts, root=root, cwd=root) is None


@pytest.mark.parametrize("command", [
    ["sed", "-n", "1,20p", "--", "README.md"],
    ["sed", "-n", "--", "1,20p", "README.md", "read.py"],
    ["sed", "-n", "1p", "read me.txt"],
    ["sed", "-n", "1p", "routes/[id].tsx"],
])  # fmt: skip
def test_a_file_after_two_dashes_or_with_a_space_is_a_file(ws, command):
    assert _shell_args.refusal(command, root=ws.resolve(), cwd=ws.resolve()) is None


@pytest.mark.parametrize("command", [
    ["sed", "-n", "--", "e ./prog", "a.txt"],
    ["sed", "pw out", "a.txt"],  # one version of sed takes this for two commands
    ["sed", "-n", "-e", "pw out", "a.txt"],
    ["sed", "-l", "5", "n;e ./prog", "a.txt"],  # the script is not the first operand here
    ["sed", "a.txt", "-e", "e ./prog"],
    ["sed", "--exp", "1,/x/e ./prog", "a.txt"],
    ["sed", "p", "a.txt", "p;e ./prog"],
    ["sed", "-l", "5", "w.txt", "a.txt"],  # the script is w.txt, or 5 in another sed
    ["sed", "-l", "5", "p", "w.txt"],
    ["sed", "--line-length", "5", "w.txt"],
    ["sed", "w.txt", "-e", "p"],  # some versions of sed take the first argument for it here
    ["sed", "-n", "--", "w.txt", "a.txt"],
])  # fmt: skip
def test_a_sed_command_that_runs_or_writes_is_seen_wherever_it_stands(ws, command):
    why = _shell_args.refusal(command, root=ws.resolve(), cwd=ws.resolve())
    assert why is not None and "executes or writes" in why
