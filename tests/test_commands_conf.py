"""default/commands.conf registers each command for the newer (chunked) protocol and Python 3.13.

The settings allowed with chunked = true are those Splunk's commands.conf.spec (10.4) lists for it, plus
python.required, which splunk-sdk-python's own test apps set beside chunked = true.
"""

import configparser
import pathlib
import re
import tempfile
import unittest

ROOT = pathlib.Path(__file__).resolve().parent.parent
CONF = ROOT / "default" / "commands.conf"
BIN = ROOT / "bin"

COMMANDS = {"ess", "esscorrelate", "essupdate"}
ALLOWED = {
    "chunked", "filename", "is_risky", "maxchunksize", "maxwait",
    "python.required", "python.version", "run_in_preview",
}
COMMAND_ARG = re.compile(r"command\.arg\.\d+")


def conf_problems(text, bin_dir):
    """Check the text of a commands.conf. Returns a list of problems."""
    parser = configparser.ConfigParser(interpolation=None, default_section="default")
    parser.optionxform = str  # Splunk's settings are case-sensitive
    parser.read_string(text)
    problems = []
    for name in parser.sections():
        stanza = parser[name]
        for key in stanza:
            if key not in ALLOWED and not COMMAND_ARG.fullmatch(key):
                problems.append(f"[{name}] {key}: not a setting for chunked = true")
        if stanza.get("chunked") != "true":
            problems.append(f"[{name}] chunked is not true")
        if stanza.get("python.version") != "python3":
            problems.append(f"[{name}] python.version is not python3")
        required = [v.strip() for v in stanza.get("python.required", "").split(",") if v.strip()]
        if "3.13" not in required:
            problems.append(f"[{name}] python.required lacks 3.13")
        if "3.9" in required:
            problems.append(f"[{name}] python.required lists 3.9")
        filename = stanza.get("filename", "")
        if pathlib.PurePath(filename).name != filename or filename.startswith("."):
            problems.append(f"[{name}] filename is not a plain name in bin/: {filename!r}")
        elif not (bin_dir / filename).is_file():
            problems.append(f"[{name}] filename not in bin/: {filename}")
    return problems


class CommandsConfTest(unittest.TestCase):

    def test_registers_the_commands(self):
        parser = configparser.ConfigParser(interpolation=None, default_section="default")
        parser.read(CONF, encoding="utf-8")
        self.assertEqual(set(parser.sections()), COMMANDS)

    def test_settings(self):
        self.assertEqual(conf_problems(CONF.read_text(encoding="utf-8"), BIN), [])

    def test_only_the_writing_command_is_risky(self):
        # Splunk Web warns when a link or URL loads a search with a risky command.
        parser = configparser.ConfigParser(interpolation=None, default_section="default")
        parser.read(CONF, encoding="utf-8")
        risky = {name for name in parser.sections() if parser[name].getboolean("is_risky", fallback=False)}
        self.assertEqual(risky, {"essupdate"})

    def test_the_writing_command_skips_previews(self):
        # A chunked command's default is false already (commands.conf.spec 10.4); essupdate says so itself.
        parser = configparser.ConfigParser(interpolation=None, default_section="default")
        parser.read(CONF, encoding="utf-8")
        self.assertEqual(parser["essupdate"].get("run_in_preview"), "false")

    def test_only_admin_runs_the_writing_command(self):
        meta = configparser.ConfigParser(interpolation=None, default_section="default")
        # The app's own stanza is [], a name configparser can't hold: read as [<app>].
        text = (ROOT / "metadata" / "default.meta").read_text(encoding="utf-8")
        meta.read_string(re.sub(r"(?m)^\[\]$", "[<app>]", text))
        self.assertEqual(meta["commands/essupdate"]["access"], "read : [ admin ], write : [ admin ]")
        self.assertEqual(meta["commands"]["access"], "read : [ * ], write : [ admin ]")
        # Every role may use the app, only admin adds objects to it; AppInspect asks for this stanza.
        self.assertEqual(meta["<app>"]["access"], "read : [ * ], write : [ admin ]")


class ConfProblemsTest(unittest.TestCase):
    """conf_problems on made-up stanzas."""

    GOOD = "[cmd]\nfilename = cmd.py\nchunked = true\npython.version = python3\npython.required = 3.13\n"

    def setUp(self):
        self.bin = pathlib.Path(self.enterContext(tempfile.TemporaryDirectory()))
        (self.bin / "cmd.py").write_text("")

    def test_good_stanza(self):
        self.assertEqual(conf_problems(self.GOOD, self.bin), [])

    def test_several_python_versions(self):
        text = self.GOOD.replace("python.required = 3.13", "python.required = 3.13, 3.14")
        self.assertEqual(conf_problems(text, self.bin), [])

    def test_legacy_setting(self):
        self.assertEqual(
            conf_problems(self.GOOD + "requires_srinfo = true\n", self.bin),
            ["[cmd] requires_srinfo: not a setting for chunked = true"],
        )

    def test_legacy_protocol(self):
        self.assertEqual(
            conf_problems(self.GOOD.replace("chunked = true", "chunked = false"), self.bin),
            ["[cmd] chunked is not true"],
        )

    def test_python_3_9(self):
        text = self.GOOD.replace("python.required = 3.13", "python.required = 3.9")
        self.assertEqual(
            conf_problems(text, self.bin),
            ["[cmd] python.required lacks 3.13", "[cmd] python.required lists 3.9"],
        )

    def test_missing_script(self):
        (self.bin / "cmd.py").unlink()
        self.assertEqual(conf_problems(self.GOOD, self.bin), ["[cmd] filename not in bin/: cmd.py"])

    def test_script_outside_bin(self):
        text = self.GOOD.replace("filename = cmd.py", "filename = ../cmd.py")
        self.assertEqual(
            conf_problems(text, self.bin), ["[cmd] filename is not a plain name in bin/: '../cmd.py'"]
        )


if __name__ == "__main__":
    unittest.main()
