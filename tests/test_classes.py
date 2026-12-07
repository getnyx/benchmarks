import unittest

from nyxbench import classes as C


class ClassesTest(unittest.TestCase):
    def test_parse_cwe_forms(self):
        self.assertEqual(C.parse_cwe("CWE-89: Improper Neutralization"), 89)
        self.assertEqual(C.parse_cwe(79), 79)
        self.assertEqual(C.parse_cwe("cwe-022"), 22)
        self.assertIsNone(C.parse_cwe(None))
        self.assertIsNone(C.parse_cwe("not a cwe"))

    def test_families(self):
        self.assertEqual(C.class_for_cwe(89), "sqli")
        self.assertEqual(C.class_for_cwe(564), "sqli")
        self.assertEqual(C.class_for_cwe(23), "path_traversal")
        self.assertEqual(C.class_for_cwe(80), "xss")
        self.assertEqual(C.class_for_cwe(916), "weakhash")
        self.assertIsNone(C.class_for_cwe(999999))

    def test_every_class_has_title(self):
        for cls in C.CLASSES:
            self.assertTrue(C.title(cls))


if __name__ == "__main__":
    unittest.main()
