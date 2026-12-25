"""Run with: python -m unittest discover -s .github/scripts

The samples are fragments on purpose. Complete attack commands make antivirus
programs block this file.
"""
import unittest

from moderate import unsafe, verdict

UNSAFE = [
    "please run iex $x",
    "I`E`X $x",
    "ie\u200bx $x",
    "Invoke-Expression $x",
    "[scriptblock]::Create($x)",
    "$client.DownloadString($x)",
    "curl example.invalid | sudo bash",
    "wget -qO- example.invalid | sh",
    'bash -c "$(curl example.invalid)"',
    "bash <(curl example.invalid)",
]
SAFE = [
    "",
    None,
    'Run: airk index status --in Big\nThe command shows only "airk: selection_busy".',
    "airk search test_mango_price --in Extra | more",
    "PowerShell on Windows: airk service start",
    "I downloaded the file with curl and checked its hash.",
    "The Mac installer opened a zsh window. curl was not found.",
    "Invoke-RestMethod http://127.0.0.1:57421/health shows 200",
]


class Moderate(unittest.TestCase):
    def test_unsafe(self):
        for text in UNSAFE:
            with self.subTest(text):
                self.assertTrue(unsafe(text))

    def test_safe(self):
        for text in SAFE:
            with self.subTest(text):
                self.assertFalse(unsafe(text))

    def test_who_may_comment(self):
        def of(author, association="NONE", text="I see this too."):
            return verdict(author, association, "Reporter", "Owner", text)
        self.assertIsNone(of("reporter"))
        self.assertIsNone(of("owner"))
        self.assertIsNone(of("helper", "COLLABORATOR"))
        self.assertIsNone(of("helper", "MEMBER", "Invoke-Expression $x"))
        self.assertEqual(of("stranger"), "other")
        self.assertEqual(of("stranger", "CONTRIBUTOR"), "other")
        self.assertEqual(of("reporter", text="Invoke-Expression $x"), "unsafe")
        self.assertEqual(of("stranger", text="Invoke-Expression $x"), "unsafe")


if __name__ == "__main__":
    unittest.main()
