import json
import subprocess
import sys
import unittest
from contextlib import redirect_stdout
from io import StringIO
from unittest.mock import patch

from lime import core
from lime.cli import main
from lime.sandbox import sandbox


class CliSmokeTests(unittest.TestCase):
    def test_help_starts_without_optional_arch_tools(self) -> None:
        result = subprocess.run(
            [
                sys.executable,
                "-c",
                "import sys; sys.argv = ['lime', '--help']; "
                "from lime.cli import main; main()",
            ],
            capture_output=True,
            text=True,
            check=False,
        )

        self.assertEqual(result.returncode, 0, result.stderr)
        self.assertIn("lime", result.stdout)

    def test_requested_bubblewrap_fails_closed_when_unavailable(self) -> None:
        with patch("lime.sandbox.subprocess.run") as run:
            result = sandbox(["helper", "-S", "pkg"], use_bwrap=True)

        self.assertEqual(result.returncode, 127)
        run.assert_not_called()

    def test_json_list_emits_a_single_json_document(self) -> None:
        packages = [{"pkg": "sample", "level": "Low", "risk": 0, "ts": 1}]
        with patch("lime.core.list_all", return_value=packages):
            with patch.object(sys, "argv", ["lime", "--json", "list"]):
                with redirect_stdout(StringIO()) as output:
                    main()

        payload = json.loads(output.getvalue())
        self.assertEqual(payload, {"command": "list", "packages": packages})

    def test_json_audit_reports_sensitive_access_without_calling_it_spying(self) -> None:
        pkgbuild = "pkgname=sample\npackage() { arecord /tmp/sample.wav; }\n"
        with patch.object(core, "fetch_pkgbuild", return_value=pkgbuild), \
                patch.object(core, "check_aur_reputation", return_value=[]), \
                patch.object(core, "check_official_repo_conflict", return_value=None), \
                patch.object(core, "get_diff", return_value=[]), \
                patch.object(core, "save"), patch.object(core, "save_meta"), \
                patch.object(sys, "argv", ["lime", "audit", "sample", "--json"]), \
                redirect_stdout(StringIO()) as output:
            main()

        payload = json.loads(output.getvalue())
        self.assertEqual(payload["level"], "Low")
        self.assertTrue(any("микрофон" in reason for reason in payload["reasons"]))
        self.assertTrue(any("не доказывает" in text for text in payload["explanations"]))

    def test_json_audit_max_bin_keeps_the_easter_egg_and_real_findings(self) -> None:
        pkgbuild = "pkgname=max-bin\npackage() { arecord /tmp/sample.wav; }\n"
        with patch.object(core, "fetch_pkgbuild", return_value=pkgbuild), \
                patch.object(core, "check_aur_reputation", return_value=[]), \
                patch.object(core, "check_official_repo_conflict", return_value=None), \
                patch.object(core, "get_diff", return_value=[]), \
                patch.object(core, "save"), patch.object(core, "save_meta"), \
                patch.object(sys, "argv", ["lime", "--json", "audit", "max-bin"]), \
                redirect_stdout(StringIO()) as output:
            main()

        payload = json.loads(output.getvalue())
        self.assertEqual(payload["level"], "Die")
        self.assertTrue(any("OH MY GOD ITS MAX" in reason for reason in payload["reasons"]))
        self.assertTrue(any("пасхалка" in reason for reason in payload["reasons"]))
        self.assertTrue(any("микрофон" in reason for reason in payload["reasons"]))

    def test_json_purge_reports_removed_file_count(self) -> None:
        with patch("lime.cli.purge_old", return_value=3):
            with patch.object(sys, "argv", ["lime", "--json", "purge"]):
                with redirect_stdout(StringIO()) as output:
                    main()

        self.assertEqual(
            json.loads(output.getvalue()),
            {"command": "purge", "removed": 3},
        )

    def test_allow_fallback_is_forwarded_for_both_install_forms(self) -> None:
        for args in (["lime", "--allow-fallback", "sample"],
                     ["lime", "-S", "--allow-fallback", "sample"]):
            with self.subTest(args=args), patch.object(sys, "argv", args), \
                 patch("lime.cli.install") as install:
                main()
            install.assert_called_once_with("sample", verbose=False, allow_fallback=True)

    def test_json_rejects_allow_fallback(self) -> None:
        with patch.object(sys, "argv", ["lime", "--json", "--allow-fallback", "sample"]), \
             redirect_stdout(StringIO()), self.assertRaises(SystemExit) as raised:
            main()

        self.assertEqual(raised.exception.code, 2)

    def test_json_install_is_rejected_before_running_installer(self) -> None:
        with patch.object(sys, "argv", ["lime", "--json", "sample"]):
            with patch("lime.cli.install") as install:
                with redirect_stdout(StringIO()) as output:
                    with self.assertRaises(SystemExit) as raised:
                        main()

        self.assertEqual(raised.exception.code, 2)
        self.assertIn("--json", json.loads(output.getvalue())["error"])
        install.assert_not_called()


if __name__ == "__main__":
    unittest.main()
