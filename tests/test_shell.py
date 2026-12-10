"""
Unit tests for the DECEPTRA Simulated Linux Shell Interpreter.

Verifies command execution, syntax confinement, metacharacter rejection,
virtual output redirection, error codes, and host isolation.
"""

import os
import unittest
from app.emulator import (
    CommandResult,
    ShellEmulator,
    VirtualFileSystem,
    create_default_filesystem,
)


class TestShellEmulator(unittest.TestCase):
    """Test suite validating ShellEmulator command parsing and execution."""

    def setUp(self) -> None:
        """Create a fresh VFS and ShellEmulator for each test."""
        self.vfs = create_default_filesystem()
        self.shell = ShellEmulator(vfs=self.vfs, user="root", hostname="deceptra-srv-01")

    # --------------------------------------------------------------------------
    # 1. Basic Commands (pwd, whoami, hostname, uname, id, help, clear)
    # --------------------------------------------------------------------------

    def test_pwd(self) -> None:
        """Verify pwd outputs current working directory with trailing newline."""
        res = self.shell.execute("pwd")
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.stdout, "/root\n")
        self.assertEqual(res.stderr, "")
        self.assertEqual(res.cwd, "/root")

    def test_whoami(self) -> None:
        """Verify whoami reflects the configured shell user."""
        res = self.shell.execute("whoami")
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.stdout, "root\n")

        # Test with admin user
        admin_shell = ShellEmulator(vfs=self.vfs, user="admin")
        res_admin = admin_shell.execute("whoami")
        self.assertEqual(res_admin.stdout, "admin\n")

    def test_hostname(self) -> None:
        """Verify hostname reads /etc/hostname or configured hostname."""
        res = self.shell.execute("hostname")
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.stdout, "deceptra-srv-01\n")

    def test_uname_options(self) -> None:
        """Verify uname flags (-s, -a, -r, -m, -n)."""
        res_default = self.shell.execute("uname")
        self.assertEqual(res_default.stdout, "Linux\n")

        res_a = self.shell.execute("uname -a")
        self.assertIn("Linux", res_a.stdout)
        self.assertIn("deceptra-srv-01", res_a.stdout)
        self.assertIn("x86_64", res_a.stdout)

        res_r = self.shell.execute("uname -r")
        self.assertIn("5.15.0", res_r.stdout)

        res_m = self.shell.execute("uname -m")
        self.assertEqual(res_m.stdout, "x86_64\n")

        res_n = self.shell.execute("uname -n")
        self.assertEqual(res_n.stdout, "deceptra-srv-01\n")

    def test_id_command(self) -> None:
        """Verify id command for root and admin users."""
        res_root = self.shell.execute("id")
        self.assertEqual(res_root.exit_code, 0)
        self.assertIn("uid=0(root)", res_root.stdout)

        admin_shell = ShellEmulator(vfs=self.vfs, user="admin")
        res_admin = admin_shell.execute("id")
        self.assertIn("uid=1000(admin)", res_admin.stdout)
        self.assertIn("groups=1000(admin)", res_admin.stdout)

    def test_help_and_clear(self) -> None:
        """Verify help lists commands and clear outputs ANSI escape code."""
        res_help = self.shell.execute("help")
        self.assertEqual(res_help.exit_code, 0)
        self.assertIn("pwd", res_help.stdout)
        self.assertIn("cat", res_help.stdout)
        self.assertIn("whoami", res_help.stdout)

        res_clear = self.shell.execute("clear")
        self.assertEqual(res_clear.exit_code, 0)
        self.assertEqual(res_clear.stdout, "\033[H\033[2J")

    # --------------------------------------------------------------------------
    # 2. Directory Navigation & Listing (cd, ls)
    # --------------------------------------------------------------------------

    def test_cd_navigation(self) -> None:
        """Verify cd behavior including relative, parent, missing, and non-directory."""
        res = self.shell.execute("cd /var/log")
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(self.shell.cwd, "/var/log")

        res_pwd = self.shell.execute("pwd")
        self.assertEqual(res_pwd.stdout, "/var/log\n")

        res_up = self.shell.execute("cd ..")
        self.assertEqual(res_up.exit_code, 0)
        self.assertEqual(self.shell.cwd, "/var")

        # cd without arguments returns to user home
        res_home = self.shell.execute("cd")
        self.assertEqual(res_home.exit_code, 0)
        self.assertEqual(self.shell.cwd, "/root")

        # cd into missing directory
        res_missing = self.shell.execute("cd /nonexistent")
        self.assertEqual(res_missing.exit_code, 1)
        self.assertIn("No such file or directory", res_missing.stderr)

        # cd into regular file
        res_file = self.shell.execute("cd /etc/hostname")
        self.assertEqual(res_file.exit_code, 1)
        self.assertIn("Not a directory", res_file.stderr)

        # cd with multiple arguments
        res_multi = self.shell.execute("cd /var /log")
        self.assertEqual(res_multi.exit_code, 1)
        self.assertIn("too many arguments", res_multi.stderr)

    def test_ls_basic_and_flags(self) -> None:
        """Verify ls listing, options (-a, -l, -la), and missing path handling."""
        res_root = self.shell.execute("ls /")
        self.assertEqual(res_root.exit_code, 0)
        self.assertIn("bin", res_root.stdout)
        self.assertIn("etc", res_root.stdout)
        self.assertNotIn(".", res_root.stdout)

        res_a = self.shell.execute("ls -a /")
        self.assertEqual(res_a.exit_code, 0)
        self.assertIn(".", res_a.stdout)
        self.assertIn("..", res_a.stdout)

        res_l = self.shell.execute("ls -l /etc")
        self.assertEqual(res_l.exit_code, 0)
        self.assertIn("total", res_l.stdout)
        self.assertIn("hostname", res_l.stdout)
        self.assertIn("-rw-r--r--", res_l.stdout)

        res_la = self.shell.execute("ls -la /etc")
        self.assertEqual(res_la.exit_code, 0)
        self.assertIn("drwxr-xr-x", res_la.stdout)

        # Invalid option
        res_invalid = self.shell.execute("ls -z /")
        self.assertEqual(res_invalid.exit_code, 2)
        self.assertIn("invalid option", res_invalid.stderr)

        # Non-existent directory
        res_missing = self.shell.execute("ls /nonexistent")
        self.assertEqual(res_missing.exit_code, 1)
        self.assertIn("cannot access", res_missing.stderr)

        # Listing a single file
        res_file = self.shell.execute("ls /etc/hostname")
        self.assertEqual(res_file.exit_code, 0)
        self.assertEqual(res_file.stdout, "hostname\n")

    # --------------------------------------------------------------------------
    # 3. File Operations (cat, echo, mkdir, touch)
    # --------------------------------------------------------------------------

    def test_cat_command(self) -> None:
        """Verify cat reading single, multiple, missing files, and directories."""
        res = self.shell.execute("cat /etc/hostname")
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.stdout, "deceptra-srv-01\n")

        # Missing file
        res_missing = self.shell.execute("cat /etc/shadow")
        self.assertEqual(res_missing.exit_code, 1)
        self.assertIn("No such file or directory", res_missing.stderr)

        # Cat a directory
        res_dir = self.shell.execute("cat /etc")
        self.assertEqual(res_dir.exit_code, 1)
        self.assertIn("Is a directory", res_dir.stderr)

        # Multiple files
        self.vfs.write_file("/tmp/a.txt", "AAA\n")
        self.vfs.write_file("/tmp/b.txt", "BBB\n")
        res_multi = self.shell.execute("cat /tmp/a.txt /tmp/b.txt")
        self.assertEqual(res_multi.exit_code, 0)
        self.assertEqual(res_multi.stdout, "AAA\nBBB\n")

    def test_echo_command(self) -> None:
        """Verify echo with trailing newline, -n flag, and multiple arguments."""
        res = self.shell.execute("echo Hello World")
        self.assertEqual(res.stdout, "Hello World\n")

        res_n = self.shell.execute("echo -n NoNewline")
        self.assertEqual(res_n.stdout, "NoNewline")

        res_empty = self.shell.execute("echo")
        self.assertEqual(res_empty.stdout, "\n")

    def test_mkdir_command(self) -> None:
        """Verify mkdir with and without -p, missing parents, and duplicates."""
        res = self.shell.execute("mkdir /tmp/testdir")
        self.assertEqual(res.exit_code, 0)
        self.assertTrue(self.vfs.is_dir("/tmp/testdir"))

        # Duplicate without -p fails
        res_dup = self.shell.execute("mkdir /tmp/testdir")
        self.assertEqual(res_dup.exit_code, 1)
        self.assertIn("File exists", res_dup.stderr)

        # Duplicate with -p succeeds
        res_p = self.shell.execute("mkdir -p /tmp/testdir")
        self.assertEqual(res_p.exit_code, 0)

        # Nested with -p
        res_nested = self.shell.execute("mkdir -p /tmp/level1/level2/level3")
        self.assertEqual(res_nested.exit_code, 0)
        self.assertTrue(self.vfs.is_dir("/tmp/level1/level2/level3"))

        # Missing operand
        res_missing = self.shell.execute("mkdir")
        self.assertEqual(res_missing.exit_code, 1)
        self.assertIn("missing operand", res_missing.stderr)

    def test_touch_command(self) -> None:
        """Verify touch creates empty files and updates existing files."""
        res = self.shell.execute("touch /tmp/touched.txt")
        self.assertEqual(res.exit_code, 0)
        self.assertTrue(self.vfs.exists("/tmp/touched.txt"))
        self.assertEqual(self.vfs.read_file("/tmp/touched.txt"), "")

        # Touch existing file
        self.vfs.write_file("/tmp/existing.txt", "data")
        res_existing = self.shell.execute("touch /tmp/existing.txt")
        self.assertEqual(res_existing.exit_code, 0)
        self.assertEqual(self.vfs.read_file("/tmp/existing.txt"), "data")

        # Touch without args
        res_noargs = self.shell.execute("touch")
        self.assertEqual(res_noargs.exit_code, 1)
        self.assertIn("missing file operand", res_noargs.stderr)

    # --------------------------------------------------------------------------
    # 4. Output Redirection (> and >>)
    # --------------------------------------------------------------------------

    def test_quoted_redirection_symbols_as_literal_text(self) -> None:
        """Verify quoted '>' and '>>' are treated as ordinary text, not redirection."""
        res_gt = self.shell.execute('echo ">"')
        self.assertEqual(res_gt.exit_code, 0)
        self.assertEqual(res_gt.stdout, ">\n")

        res_single_quote = self.shell.execute("echo 'hello > world'")
        self.assertEqual(res_single_quote.exit_code, 0)
        self.assertEqual(res_single_quote.stdout, "hello > world\n")

        res_double_gt = self.shell.execute('echo "a >> b"')
        self.assertEqual(res_double_gt.exit_code, 0)
        self.assertEqual(res_double_gt.stdout, "a >> b\n")

        # Verify no rogue files created in VFS
        self.assertFalse(self.vfs.exists("/root/world"))
        self.assertFalse(self.vfs.exists("/root/b"))

    def test_output_redirection_overwrite(self) -> None:
        """Verify '>' writes stdout to virtual file and clears result stdout."""
        res = self.shell.execute("echo 'redirection test' > /tmp/output.txt")
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(res.stdout, "")  # stdout redirected
        self.assertTrue(self.vfs.exists("/tmp/output.txt"))
        self.assertEqual(self.vfs.read_file("/tmp/output.txt"), "redirection test\n")

        # Overwrite with new content
        res_ow = self.shell.execute("echo 'second line' > /tmp/output.txt")
        self.assertEqual(res_ow.exit_code, 0)
        self.assertEqual(self.vfs.read_file("/tmp/output.txt"), "second line\n")

    def test_output_redirection_append(self) -> None:
        """Verify '>>' appends stdout to existing virtual file."""
        self.shell.execute("echo line1 > /tmp/append_test.txt")
        res = self.shell.execute("echo line2 >> /tmp/append_test.txt")
        self.assertEqual(res.exit_code, 0)
        self.assertEqual(self.vfs.read_file("/tmp/append_test.txt"), "line1\nline2\n")

    def test_unspaced_and_quoted_path_redirection(self) -> None:
        """Verify unspaced 'echo hello> /tmp/b.txt' and quoted filenames with spaces."""
        res_unspaced = self.shell.execute("echo hello> /tmp/b.txt")
        self.assertEqual(res_unspaced.exit_code, 0)
        self.assertEqual(self.vfs.read_file("/tmp/b.txt"), "hello\n")

        res_spaced = self.shell.execute('echo "space content" > "/tmp/my output file.txt"')
        self.assertEqual(res_spaced.exit_code, 0)
        self.assertTrue(self.vfs.exists("/tmp/my output file.txt"))
        self.assertEqual(self.vfs.read_file("/tmp/my output file.txt"), "space content\n")

    def test_multiple_or_malformed_redirection_rejected(self) -> None:
        """Verify multiple redirection operators and missing targets are rejected."""
        # Multiple redirections
        res_multi1 = self.shell.execute("echo hello > a > b")
        self.assertEqual(res_multi1.exit_code, 2)
        self.assertIn("multiple redirection operators not supported", res_multi1.stderr)

        res_multi2 = self.shell.execute("echo hello > a >> b")
        self.assertEqual(res_multi2.exit_code, 2)
        self.assertIn("multiple redirection operators not supported", res_multi2.stderr)

        # Missing targets
        res_miss1 = self.shell.execute("echo hello >")
        self.assertEqual(res_miss1.exit_code, 2)
        self.assertIn("syntax error near unexpected token 'newline'", res_miss1.stderr)

        res_miss2 = self.shell.execute("echo hello >>")
        self.assertEqual(res_miss2.exit_code, 2)
        self.assertIn("syntax error near unexpected token 'newline'", res_miss2.stderr)

    def test_redirection_to_missing_directory(self) -> None:
        """Verify redirection to non-existent directory reports error."""
        res = self.shell.execute("echo text > /missing_dir/out.txt")
        self.assertEqual(res.exit_code, 1)
        self.assertIn("No such directory", res.stderr)

    def test_redirection_single_target_and_quoted_spaces(self) -> None:
        """Verify valid single redirection target and quoted target paths with spaces."""
        # Single target
        res1 = self.shell.execute("echo 'sample payload' > /tmp/valid_single.txt")
        self.assertEqual(res1.exit_code, 0)
        self.assertEqual(self.vfs.read_file("/tmp/valid_single.txt"), "sample payload\n")

        # Quoted filename with spaces
        res2 = self.shell.execute('echo "data with space" > "/tmp/spaced filename.txt"')
        self.assertEqual(res2.exit_code, 0)
        self.assertTrue(self.vfs.exists("/tmp/spaced filename.txt"))
        self.assertEqual(self.vfs.read_file("/tmp/spaced filename.txt"), "data with space\n")

        # Standalone creation with quoted spaces
        res3 = self.shell.execute('> "/tmp/empty spaced file.txt"')
        self.assertEqual(res3.exit_code, 0)
        self.assertTrue(self.vfs.exists("/tmp/empty spaced file.txt"))
        self.assertEqual(self.vfs.read_file("/tmp/empty spaced file.txt"), "")

    def test_redirection_empty_quoted_target_rejected(self) -> None:
        """Verify empty quoted redirection targets (e.g. > '' or > "") are rejected."""
        empty_targets = [
            'echo hello > ""',
            "echo hello > ''",
            '> ""',
            "> ''",
            'echo hello >> ""',
            'echo hello > "   "',
        ]
        for payload in empty_targets:
            with self.subTest(payload=payload):
                res = self.shell.execute(payload)
                self.assertEqual(res.exit_code, 2)
                self.assertIn("syntax error", res.stderr)

    def test_redirection_multiple_targets_rejected(self) -> None:
        """Verify multiple redirection target tokens are rejected with a syntax error."""
        multi_targets = [
            "echo hello > /tmp/out1.txt /tmp/out2.txt",
            "echo hello > a b",
            "> /tmp/out1.txt /tmp/out2.txt",
            "> a b",
            "echo hello >> file1.txt file2.txt",
        ]
        for payload in multi_targets:
            with self.subTest(payload=payload):
                res = self.shell.execute(payload)
                self.assertEqual(res.exit_code, 2)
                self.assertIn("syntax error", res.stderr)
                self.assertIn("multiple redirection targets not supported", res.stderr)

    def test_invalid_redirection_does_not_modify_vfs(self) -> None:
        """Verify that rejected redirections never create, overwrite, or modify VFS files."""
        # 1. Multiple target tokens do not create files
        res_multi = self.shell.execute("echo test > /tmp/bad_out1.txt /tmp/bad_out2.txt")
        self.assertEqual(res_multi.exit_code, 2)
        self.assertFalse(self.vfs.exists("/tmp/bad_out1.txt"))
        self.assertFalse(self.vfs.exists("/tmp/bad_out2.txt"))
        self.assertFalse(self.vfs.exists("/root/bad_out2.txt"))

        # 2. Empty target does not create or modify files
        res_empty = self.shell.execute('echo test > ""')
        self.assertEqual(res_empty.exit_code, 2)

        res_standalone_empty = self.shell.execute('> ""')
        self.assertEqual(res_standalone_empty.exit_code, 2)

        # 3. Existing files are not overwritten when redirection is invalid
        original_content = self.vfs.read_file("/etc/os-release")
        res_existing = self.shell.execute('echo "corrupted" > /etc/os-release trailing_arg')
        self.assertEqual(res_existing.exit_code, 2)
        self.assertEqual(self.vfs.read_file("/etc/os-release"), original_content)

        # 4. Standalone multiple targets do not create files
        res_standalone_multi = self.shell.execute("> /tmp/standalone_bad.txt extra_token")
        self.assertEqual(res_standalone_multi.exit_code, 2)
        self.assertFalse(self.vfs.exists("/tmp/standalone_bad.txt"))
        self.assertFalse(self.vfs.exists("/root/extra_token"))

    # --------------------------------------------------------------------------
    # 5. Quotes, Whitespace & Command Line Parsing
    # --------------------------------------------------------------------------

    def test_quoted_arguments(self) -> None:
        """Verify single and double quotes preserving whitespace."""
        res_single = self.shell.execute("echo 'single quoted phrase with spaces'")
        self.assertEqual(res_single.stdout, "single quoted phrase with spaces\n")

        res_double = self.shell.execute('echo "double quoted phrase with spaces"')
        self.assertEqual(res_double.stdout, "double quoted phrase with spaces\n")

        # Spaced directory creation
        res_mkdir = self.shell.execute('mkdir "/tmp/my documents"')
        self.assertEqual(res_mkdir.exit_code, 0)
        self.assertTrue(self.vfs.is_dir("/tmp/my documents"))

    def test_unclosed_quotes(self) -> None:
        """Verify unclosed quotes return syntax error with exit code 2."""
        res = self.shell.execute("echo 'unclosed quote")
        self.assertEqual(res.exit_code, 2)
        self.assertIn("syntax error", res.stderr)

    # --------------------------------------------------------------------------
    # 6. Unknown Commands
    # --------------------------------------------------------------------------

    def test_unknown_commands(self) -> None:
        """Verify unknown commands return command not found with exit code 127."""
        unknowns = ["nmap", "sudo", "curl", "python", "gcc", "bash", "ssh"]
        for cmd in unknowns:
            with self.subTest(command=cmd):
                res = self.shell.execute(f"{cmd} -h")
                self.assertEqual(res.exit_code, 127)
                self.assertIn(f"bash: {cmd}: command not found", res.stderr)

    # --------------------------------------------------------------------------
    # 7. Critical Security: Shell Metacharacters & Injection Confinement
    # --------------------------------------------------------------------------

    def test_command_substitution_quoting_rules(self) -> None:
        """
        Verify command substitution rules:
        - Single-quoted substitution is treated as literal text.
        - Unquoted and double-quoted substitution must be rejected.
        """
        # Single-quoted: treated as literal text
        res_sq1 = self.shell.execute("echo '$(whoami)'")
        self.assertEqual(res_sq1.exit_code, 0)
        self.assertEqual(res_sq1.stdout, "$(whoami)\n")

        res_sq2 = self.shell.execute("echo '`id`'")
        self.assertEqual(res_sq2.exit_code, 0)
        self.assertEqual(res_sq2.stdout, "`id`\n")

        # Double-quoted: rejected
        res_dq1 = self.shell.execute('echo "$(whoami)"')
        self.assertEqual(res_dq1.exit_code, 2)
        self.assertIn("command substitution is not supported", res_dq1.stderr)

        res_dq2 = self.shell.execute('echo "`id`"')
        self.assertEqual(res_dq2.exit_code, 2)
        self.assertIn("command substitution is not supported", res_dq2.stderr)

        # Unquoted: rejected
        res_uq1 = self.shell.execute("echo $(whoami)")
        self.assertEqual(res_uq1.exit_code, 2)
        self.assertIn("command substitution is not supported", res_uq1.stderr)

        res_uq2 = self.shell.execute("echo `id`")
        self.assertEqual(res_uq2.exit_code, 2)
        self.assertIn("command substitution is not supported", res_uq2.stderr)

        res_uq3 = self.shell.execute("$(whoami)")
        self.assertEqual(res_uq3.exit_code, 2)
        self.assertIn("command substitution is not supported", res_uq3.stderr)

    def test_quoted_shell_metacharacters(self) -> None:
        """Verify quoted semicolons, pipes, and chaining operators are treated as ordinary text."""
        res_semi = self.shell.execute("echo 'hello; world'")
        self.assertEqual(res_semi.exit_code, 0)
        self.assertEqual(res_semi.stdout, "hello; world\n")

        res_pipe = self.shell.execute("echo 'hello | world'")
        self.assertEqual(res_pipe.exit_code, 0)
        self.assertEqual(res_pipe.stdout, "hello | world\n")

        res_and = self.shell.execute('echo "hello && world"')
        self.assertEqual(res_and.exit_code, 0)
        self.assertEqual(res_and.stdout, "hello && world\n")

        res_dq_semi = self.shell.execute('echo "hello; world"')
        self.assertEqual(res_dq_semi.exit_code, 0)
        self.assertEqual(res_dq_semi.stdout, "hello; world\n")

        res_dq_pipe = self.shell.execute('echo "hello | world"')
        self.assertEqual(res_dq_pipe.exit_code, 0)
        self.assertEqual(res_dq_pipe.stdout, "hello | world\n")

    def test_unsupported_metacharacters_rejected(self) -> None:
        """Verify unquoted pipes, semicolons, subshells, and background operators are rejected."""
        unsupported = [
            ("cat /etc/passwd | grep root", "|"),
            ("echo hello; whoami", ";"),
            ("echo 1 && echo 2", "&"),
            ("sleep 10 &", "&"),
            ("cat < /etc/hostname", "<"),
            ("(cd /tmp && pwd)", "("),
        ]
        for payload, token in unsupported:
            with self.subTest(payload=payload):
                res = self.shell.execute(payload)
                self.assertEqual(res.exit_code, 2)
                self.assertIn(f"syntax error near unexpected token '{token}'", res.stderr)

    # --------------------------------------------------------------------------
    # 8. Instance Isolation & Host Isolation
    # --------------------------------------------------------------------------

    def test_independent_shell_instances(self) -> None:
        """Verify two shells with distinct VFS instances do not share state."""
        vfs1 = create_default_filesystem()
        vfs2 = create_default_filesystem()
        shell1 = ShellEmulator(vfs=vfs1, user="root")
        shell2 = ShellEmulator(vfs=vfs2, user="admin")

        shell1.execute("mkdir /tmp/shell1_dir")
        shell1.execute("cd /var/log")

        # shell2 must not have shell1's directory or cwd
        self.assertTrue(vfs1.is_dir("/tmp/shell1_dir"))
        self.assertFalse(vfs2.exists("/tmp/shell1_dir"))
        self.assertEqual(shell1.cwd, "/var/log")
        self.assertEqual(shell2.cwd, "/root")

    def test_host_os_isolation(self) -> None:
        """Verify that shell execution touches zero host files or processes."""
        host_snapshot_before = set(os.listdir("."))

        # Run multiple shell commands modifying virtual environment
        self.shell.execute("touch /tmp/host_test.txt")
        self.shell.execute("echo 'telemetry' > /tmp/host_test.txt")
        self.shell.execute("mkdir -p /var/log/honeypot")
        self.shell.execute("cat /tmp/host_test.txt")

        host_snapshot_after = set(os.listdir("."))

        # Verify host workspace remains identical
        self.assertEqual(host_snapshot_before, host_snapshot_after)
        self.assertFalse(os.path.exists("host_test.txt"))
        self.assertFalse(os.path.exists("honeypot"))


if __name__ == "__main__":
    unittest.main()
