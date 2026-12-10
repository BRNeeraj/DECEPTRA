"""
Simulated Linux Shell Interpreter for DECEPTRA.

CRITICAL SECURITY PRINCIPLES:
1. Zero Host Execution: Never invoke real host processes, subprocess, os.system,
   eval, exec, or external shell interpreters.
2. In-Memory VFS Operations Only: All filesystem interactions operate strictly
   on the injected VirtualFileSystem instance.
3. Strict Syntax Confinement: Metacharacters (pipes, semicolons, command substitution,
   background operators) are explicitly rejected rather than interpreted.
4. Output Redirection Safety: Redirection writes exclusively to virtual files.
"""

from __future__ import annotations

import shlex
import time
from dataclasses import dataclass
from typing import Optional

from app.emulator.filesystem import (
    VFSError,
    VFSFileExistsError,
    VFSFileNotFoundError,
    VFSIsADirectoryError,
    VFSNotADirectoryError,
    VirtualFileSystem,
)


@dataclass
class CommandResult:
    """Structured result returned from executing a simulated shell command."""
    command: str
    stdout: str = ""
    stderr: str = ""
    exit_code: int = 0
    cwd: str = "/"


class ShellEmulator:
    """
    In-memory deterministic Linux command interpreter.

    Operates strictly within an injected VirtualFileSystem instance and simulates
    common coreutils with Linux-like outputs, error messages, and exit codes.
    """

    def __init__(
        self,
        vfs: VirtualFileSystem,
        user: str = "root",
        hostname: str = "deceptra-srv-01",
    ) -> None:
        """
        Initialize the shell interpreter.

        Args:
            vfs: The in-memory VirtualFileSystem instance.
            user: Simulated active username (default: 'root').
            hostname: Simulated host network name (default: 'deceptra-srv-01').
        """
        self.vfs = vfs
        self.user = user
        self.hostname = hostname

        # Register built-in commands
        self._builtins = {
            "pwd": self._cmd_pwd,
            "ls": self._cmd_ls,
            "cd": self._cmd_cd,
            "cat": self._cmd_cat,
            "echo": self._cmd_echo,
            "mkdir": self._cmd_mkdir,
            "touch": self._cmd_touch,
            "whoami": self._cmd_whoami,
            "hostname": self._cmd_hostname,
            "uname": self._cmd_uname,
            "id": self._cmd_id,
            "help": self._cmd_help,
            "clear": self._cmd_clear,
        }

    @property
    def cwd(self) -> str:
        """Return the current working directory of the underlying VFS."""
        return self.vfs.cwd

    # --------------------------------------------------------------------------
    # Main Execution Entry Point
    # --------------------------------------------------------------------------

    def execute(self, command_line: str) -> CommandResult:
        """
        Parse and execute a single simulated command line string.

        Performs syntax validation, redirection handling, and dispatches to
        built-in command handlers.
        """
        if not isinstance(command_line, str):
            return CommandResult(
                command=str(command_line),
                stderr="bash: invalid command input type\n",
                exit_code=1,
                cwd=self.vfs.cwd,
            )

        stripped = command_line.strip()
        if not stripped:
            return CommandResult(command=command_line, cwd=self.vfs.cwd)

        # 1. Metacharacter & Syntax Confinement Check
        syntax_err = self._check_unsupported_syntax(stripped)
        if syntax_err:
            return CommandResult(
                command=command_line,
                stderr=syntax_err,
                exit_code=2,
                cwd=self.vfs.cwd,
            )

        # 2. Extract unquoted output redirection (> or >>)
        cmd_part, redirect_op, target_part, redir_err = self._extract_unquoted_redirection(stripped)
        if redir_err:
            return CommandResult(
                command=command_line,
                stderr=redir_err,
                exit_code=2,
                cwd=self.vfs.cwd,
            )

        # 3. Tokenize target path and command part using shlex
        redirect_target: Optional[str] = None

        if redirect_op is not None:
            assert target_part is not None
            try:
                target_tokens = shlex.split(target_part)
            except ValueError as e:
                return CommandResult(
                    command=command_line,
                    stderr=f"bash: syntax error: {str(e)}\n",
                    exit_code=2,
                    cwd=self.vfs.cwd,
                )

            if not target_tokens:
                return CommandResult(
                    command=command_line,
                    stderr="bash: syntax error near unexpected token 'newline'\n",
                    exit_code=2,
                    cwd=self.vfs.cwd,
                )

            if len(target_tokens) > 1:
                return CommandResult(
                    command=command_line,
                    stderr="bash: syntax error: multiple redirection targets not supported\n",
                    exit_code=2,
                    cwd=self.vfs.cwd,
                )

            if not target_tokens[0] or not target_tokens[0].strip():
                return CommandResult(
                    command=command_line,
                    stderr="bash: syntax error: empty redirection target\n",
                    exit_code=2,
                    cwd=self.vfs.cwd,
                )

            redirect_target = target_tokens[0]

        try:
            cmd_tokens = shlex.split(cmd_part)
        except ValueError as e:
            return CommandResult(
                command=command_line,
                stderr=f"bash: syntax error: {str(e)}\n",
                exit_code=2,
                cwd=self.vfs.cwd,
            )

        # 4. If command tokens are empty but redirection target is present (e.g. '> file')
        if not cmd_tokens:
            if redirect_target:
                try:
                    if redirect_op == ">" or not self.vfs.exists(redirect_target):
                        self.vfs.write_file(redirect_target, "")
                    return CommandResult(command=command_line, cwd=self.vfs.cwd)
                except VFSError as e:
                    return CommandResult(
                        command=command_line,
                        stderr=f"bash: {redirect_target}: {str(e)}\n",
                        exit_code=1,
                        cwd=self.vfs.cwd,
                    )
            return CommandResult(command=command_line, cwd=self.vfs.cwd)

        # 5. Dispatch command
        cmd = cmd_tokens[0]
        args = cmd_tokens[1:]

        handler = self._builtins.get(cmd)
        if handler is None:
            stdout, stderr, exit_code = "", f"bash: {cmd}: command not found\n", 127
        else:
            try:
                stdout, stderr, exit_code = handler(args)
            except Exception as e:
                stdout, stderr, exit_code = "", f"bash: {cmd}: internal error: {str(e)}\n", 1

        # 6. Apply Redirection to Virtual File if Requested
        if redirect_target is not None:
            # In Linux, redirection truncates/creates target even if command exits with error
            try:
                if redirect_op == ">":
                    self.vfs.write_file(redirect_target, stdout if exit_code == 0 else "")
                elif redirect_op == ">>":
                    existing = self.vfs.read_file(redirect_target) if self.vfs.exists(redirect_target) else ""
                    self.vfs.write_file(redirect_target, existing + (stdout if exit_code == 0 else ""))
                stdout = ""  # Stdout is absorbed by redirection
            except VFSError as e:
                stderr += f"bash: {redirect_target}: {str(e)}\n"
                exit_code = 1

        return CommandResult(
            command=command_line,
            stdout=stdout,
            stderr=stderr,
            exit_code=exit_code,
            cwd=self.vfs.cwd,
        )

    # --------------------------------------------------------------------------
    # Syntax Safety Checks & Redirection Parser
    # --------------------------------------------------------------------------

    def _check_unsupported_syntax(self, line: str) -> Optional[str]:
        """
        Inspect command string for dangerous or unsupported shell metacharacters.

        Rejects unquoted and double-quoted command substitution, and unquoted
        pipes, semicolons, subshells, and background operators.
        Single-quoted strings are treated strictly as literal text.
        """
        in_single = False
        in_double = False
        escaped = False
        i = 0
        n = len(line)

        while i < n:
            c = line[i]

            if escaped:
                escaped = False
                i += 1
                continue

            if c == "\\" and not in_single:
                escaped = True
                i += 1
                continue

            if c == "'" and not in_double:
                in_single = not in_single
                i += 1
                continue
            elif c == '"' and not in_single:
                in_double = not in_double
                i += 1
                continue

            # In POSIX shell, everything inside single quotes is literal text
            if in_single:
                i += 1
                continue

            # Command substitution check: $(...) or `...`
            # Prohibited if unquoted OR inside double quotes
            if c == "`":
                return "bash: syntax error: command substitution is not supported\n"
            if c == "$" and i + 1 < n and line[i + 1] == "(":
                return "bash: syntax error: command substitution is not supported\n"

            # Check unquoted shell operators (pipes, semicolons, chaining, subshells)
            if not in_double:
                if c in (";", "|", "&", "<", "(", ")"):
                    return f"bash: syntax error near unexpected token '{c}'\n"

            i += 1

        return None

    def _extract_unquoted_redirection(
        self, line: str
    ) -> tuple[str, Optional[str], Optional[str], Optional[str]]:
        """
        Scan line for unquoted '>' or '>>' operators.

        Preserves quoted literal '>' and '>>' as ordinary argument text.
        Returns:
            (cmd_part, redirect_operator, target_part, error_message)
        """
        in_single = False
        in_double = False
        escaped = False
        i = 0
        n = len(line)
        redirections: list[tuple[int, int, str]] = []

        while i < n:
            c = line[i]

            if escaped:
                escaped = False
                i += 1
                continue

            if c == "\\" and not in_single:
                escaped = True
                i += 1
                continue

            if c == "'" and not in_double:
                in_single = not in_single
                i += 1
                continue
            elif c == '"' and not in_single:
                in_double = not in_double
                i += 1
                continue

            # Only unquoted '>' and '>>' trigger output redirection
            if not in_single and not in_double:
                if c == ">":
                    if i + 1 < n and line[i + 1] == ">":
                        redirections.append((i, i + 2, ">>"))
                        i += 2
                        continue
                    else:
                        redirections.append((i, i + 1, ">"))
                        i += 1
                        continue

            i += 1

        if not redirections:
            return line, None, None, None

        if len(redirections) > 1:
            return "", None, None, "bash: syntax error: multiple redirection operators not supported\n"

        start, end, op = redirections[0]
        cmd_part = line[:start]
        target_part = line[end:].strip()

        if not target_part:
            return "", None, None, "bash: syntax error near unexpected token 'newline'\n"

        return cmd_part, op, target_part, None

    # --------------------------------------------------------------------------
    # Built-in Commands Implementation
    # --------------------------------------------------------------------------

    def _cmd_pwd(self, args: list[str]) -> tuple[str, str, int]:
        """pwd - Print current working directory."""
        return f"{self.vfs.pwd()}\n", "", 0

    def _cmd_cd(self, args: list[str]) -> tuple[str, str, int]:
        """cd [dir] - Change working directory."""
        if len(args) == 0:
            target = "/root" if self.user == "root" else f"/home/{self.user}"
        elif len(args) == 1:
            target = args[0]
        else:
            return "", "bash: cd: too many arguments\n", 1

        try:
            self.vfs.cd(target)
            return "", "", 0
        except VFSFileNotFoundError:
            return "", f"bash: cd: {target}: No such file or directory\n", 1
        except VFSNotADirectoryError:
            return "", f"bash: cd: {target}: Not a directory\n", 1
        except VFSError as e:
            return "", f"bash: cd: {target}: {str(e)}\n", 1

    def _cmd_ls(self, args: list[str]) -> tuple[str, str, int]:
        """ls [-a] [-l] [dir...] - List directory contents."""
        show_all = False
        long_format = False
        paths: list[str] = []

        # Parse flags
        for arg in args:
            if arg.startswith("-") and len(arg) > 1:
                flags = arg[1:]
                for flag in flags:
                    if flag == "a":
                        show_all = True
                    elif flag == "l":
                        long_format = True
                    else:
                        return "", f"ls: invalid option -- '{flag}'\n", 2
            else:
                paths.append(arg)

        if not paths:
            paths = [self.vfs.pwd()]

        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        has_error = False
        multiple = len(paths) > 1

        for idx, p in enumerate(paths):
            if not self.vfs.exists(p):
                stderr_parts.append(f"ls: cannot access '{p}': No such file or directory\n")
                has_error = True
                continue

            if self.vfs.is_file(p):
                stat_info = self.vfs.stat(p)
                if long_format:
                    t_str = time.strftime("%b %d %H:%M", time.localtime(stat_info["modified_at"]))
                    stdout_parts.append(
                        f"-rw-r--r-- 1 {stat_info['owner']} {stat_info['group']} "
                        f"{stat_info['size']:>5} {t_str} {stat_info['name']}\n"
                    )
                else:
                    stdout_parts.append(f"{stat_info['name']}\n")
                continue

            # Path is a directory
            if multiple:
                stdout_parts.append(f"{p}:\n")

            entries = self.vfs.ls(p)
            if show_all:
                entries = [".", ".."] + entries
            else:
                entries = [e for e in entries if not e.startswith(".")]

            if long_format:
                lines = [f"total {len(entries) * 4}"]
                for name in entries:
                    if name == ".":
                        entry_path = p
                    elif name == "..":
                        entry_path = self.vfs.resolve_path(f"{p}/..")
                    else:
                        entry_path = f"{p.rstrip('/')}/{name}"

                    if self.vfs.exists(entry_path):
                        info = self.vfs.stat(entry_path)
                        prefix = "drwxr-xr-x" if info["is_dir"] else "-rw-r--r--"
                        size = info["size"]
                        owner = info["owner"]
                        group = info["group"]
                        t_str = time.strftime("%b %d %H:%M", time.localtime(info["modified_at"]))
                    else:
                        prefix = "drwxr-xr-x"
                        size = 4096
                        owner = "root"
                        group = "root"
                        t_str = time.strftime("%b %d %H:%M")

                    lines.append(f"{prefix} 2 {owner} {group} {size:>5} {t_str} {name}")
                stdout_parts.append("\n".join(lines) + "\n")
            else:
                if entries:
                    stdout_parts.append("  ".join(entries) + "\n")

            if multiple and idx < len(paths) - 1:
                stdout_parts.append("\n")

        return "".join(stdout_parts), "".join(stderr_parts), (1 if has_error else 0)

    def _cmd_cat(self, args: list[str]) -> tuple[str, str, int]:
        """cat [file...] - Concatenate and print file contents."""
        if not args:
            return "", "", 0

        stdout_parts: list[str] = []
        stderr_parts: list[str] = []
        has_error = False

        for path in args:
            try:
                content = self.vfs.read_file(path)
                stdout_parts.append(content)
            except VFSFileNotFoundError:
                stderr_parts.append(f"cat: {path}: No such file or directory\n")
                has_error = True
            except VFSIsADirectoryError:
                stderr_parts.append(f"cat: {path}: Is a directory\n")
                has_error = True
            except VFSError as e:
                stderr_parts.append(f"cat: {path}: {str(e)}\n")
                has_error = True

        return "".join(stdout_parts), "".join(stderr_parts), (1 if has_error else 0)

    def _cmd_echo(self, args: list[str]) -> tuple[str, str, int]:
        """echo [-n] [string...] - Write arguments to standard output."""
        trailing_newline = True
        tokens = args

        if tokens and tokens[0] == "-n":
            trailing_newline = False
            tokens = tokens[1:]

        output = " ".join(tokens)
        if trailing_newline:
            output += "\n"

        return output, "", 0

    def _cmd_mkdir(self, args: list[str]) -> tuple[str, str, int]:
        """mkdir [-p] <dir...> - Create directories."""
        parents = False
        dirs: list[str] = []

        for arg in args:
            if arg == "-p":
                parents = True
            elif arg.startswith("-"):
                return "", f"mkdir: invalid option -- '{arg}'\n", 1
            else:
                dirs.append(arg)

        if not dirs:
            return "", "mkdir: missing operand\n", 1

        stderr_parts: list[str] = []
        has_error = False

        for d in dirs:
            try:
                self.vfs.mkdir(d, parents=parents)
            except VFSFileExistsError:
                if not parents:
                    stderr_parts.append(f"mkdir: cannot create directory '{d}': File exists\n")
                    has_error = True
            except VFSFileNotFoundError:
                stderr_parts.append(f"mkdir: cannot create directory '{d}': No such file or directory\n")
                has_error = True
            except VFSNotADirectoryError:
                stderr_parts.append(f"mkdir: cannot create directory '{d}': Not a directory\n")
                has_error = True
            except VFSError as e:
                stderr_parts.append(f"mkdir: cannot create directory '{d}': {str(e)}\n")
                has_error = True

        return "", "".join(stderr_parts), (1 if has_error else 0)

    def _cmd_touch(self, args: list[str]) -> tuple[str, str, int]:
        """touch <file...> - Update file timestamps or create empty files."""
        if not args:
            return "", "touch: missing file operand\n", 1

        stderr_parts: list[str] = []
        has_error = False

        for p in args:
            try:
                if self.vfs.exists(p):
                    if self.vfs.is_file(p):
                        content = self.vfs.read_file(p)
                        self.vfs.write_file(p, content)
                else:
                    self.vfs.write_file(p, "")
            except VFSFileNotFoundError:
                stderr_parts.append(f"touch: cannot touch '{p}': No such file or directory\n")
                has_error = True
            except VFSError as e:
                stderr_parts.append(f"touch: cannot touch '{p}': {str(e)}\n")
                has_error = True

        return "", "".join(stderr_parts), (1 if has_error else 0)

    def _cmd_whoami(self, args: list[str]) -> tuple[str, str, int]:
        """whoami - Print active username."""
        return f"{self.user}\n", "", 0

    def _cmd_hostname(self, args: list[str]) -> tuple[str, str, int]:
        """hostname - Print system hostname."""
        if self.vfs.exists("/etc/hostname"):
            try:
                name = self.vfs.read_file("/etc/hostname").strip()
                return f"{name}\n", "", 0
            except VFSError:
                pass
        return f"{self.hostname}\n", "", 0

    def _cmd_uname(self, args: list[str]) -> tuple[str, str, int]:
        """uname [-a|-s|-r|-m|-n] - Print system information."""
        kernel_name = "Linux"
        nodename = self.hostname
        kernel_release = "5.15.0-88-generic"
        kernel_version = "#98-Ubuntu SMP Mon Oct 2 15:18:56 UTC 2023"
        machine = "x86_64"
        os_name = "GNU/Linux"

        if not args or "-s" in args:
            return f"{kernel_name}\n", "", 0
        if "-a" in args:
            full = f"{kernel_name} {nodename} {kernel_release} {kernel_version} {machine} {machine} {machine} {os_name}"
            return f"{full}\n", "", 0
        if "-r" in args:
            return f"{kernel_release}\n", "", 0
        if "-m" in args:
            return f"{machine}\n", "", 0
        if "-n" in args:
            return f"{nodename}\n", "", 0

        return f"{kernel_name}\n", "", 0

    def _cmd_id(self, args: list[str]) -> tuple[str, str, int]:
        """id - Print user and group identities."""
        if self.user == "root":
            return "uid=0(root) gid=0(root) groups=0(root)\n", "", 0
        elif self.user == "admin":
            return (
                "uid=1000(admin) gid=1000(admin) "
                "groups=1000(admin),4(adm),24(cdrom),27(sudo),30(dip),46(plugdev)\n",
                "",
                0,
            )
        else:
            return f"uid=1001({self.user}) gid=1001({self.user}) groups=1001({self.user})\n", "", 0

    def _cmd_help(self, args: list[str]) -> tuple[str, str, int]:
        """help - Display information about builtin commands."""
        help_text = (
            "DECEPTRA Simulated Linux Shell, version 1.0.0-release\n"
            "These shell commands are defined internally. Type `help` to see this list.\n\n"
            "  cat [file...]              Concatenate and print files\n"
            "  cd [dir]                   Change working directory\n"
            "  clear                      Clear the terminal screen\n"
            "  echo [-n] [string...]      Write arguments to standard output\n"
            "  help                       Display information about builtin commands\n"
            "  hostname                   Show system hostname\n"
            "  id                         Print user and group IDs\n"
            "  ls [-a] [-l] [dir...]      List directory contents\n"
            "  mkdir [-p] <dir...>        Create directories\n"
            "  pwd                        Print current working directory\n"
            "  touch <file...>            Update file timestamps or create empty files\n"
            "  uname [-a|-s|-r|-m]        Print system information\n"
            "  whoami                     Print current username\n"
        )
        return help_text, "", 0

    def _cmd_clear(self, args: list[str]) -> tuple[str, str, int]:
        """clear - Clear the terminal screen."""
        return "\033[H\033[2J", "", 0
