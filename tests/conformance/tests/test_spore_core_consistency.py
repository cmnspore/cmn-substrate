"""spore-core.json (the draft) must agree with the core of spore.json.

This file lives in cmn-spec only: it reads the authoritative schemas next to
the conformance suite, and the suite's copy in other repositories excludes it.
"""

import json
from pathlib import Path
import unittest


SCHEMAS = Path(__file__).resolve().parents[3] / "schemas" / "v1"
# Written by publishing, so the draft forbids or defines them differently.
PUBLISHED_DIFFERENTLY = {"cmn", "key", "size_bytes", "updated_at_epoch_ms", "bonds", "tree"}


def load(name):
    return json.loads((SCHEMAS / name).read_text(encoding="utf-8"))


class SporeCoreConsistencyTests(unittest.TestCase):
    @classmethod
    def setUpClass(cls):
        cls.defs = load("spore.json")["$defs"]
        cls.core = cls.defs["spore_core"]
        cls.draft = load("spore-core.json")

    def test_fields_match(self):
        self.assertEqual(set(self.draft["properties"]) - {"$schema"}, set(self.core["properties"]))
        for name, definition in self.core["properties"].items():
            if name not in PUBLISHED_DIFFERENTLY:
                with self.subTest(field=name):
                    self.assertEqual(self.draft["properties"][name], definition)

    def test_draft_requires_nothing_the_core_leaves_optional(self):
        self.assertLessEqual(set(self.draft["required"]) - {"$schema"}, set(self.core["required"]))

    def test_draft_cannot_state_computed_values(self):
        for name in ("size_bytes", "updated_at_epoch_ms"):
            self.assertIs(self.draft["properties"][name], False)
        self.assertIs(self.draft["$defs"]["draft_tree"]["properties"]["hash"], False)

    def test_bond_and_tree_differ_only_where_publishing_writes(self):
        bond = dict(self.defs["bond"]["properties"])
        draft_bond = dict(self.draft["$defs"]["draft_bond"]["properties"])
        self.assertEqual(draft_bond.pop("relation")["not"], {"const": "spawned_from"})
        bond.pop("relation")
        self.assertEqual(draft_bond, bond)
        tree = dict(self.defs["tree"]["properties"])
        draft_tree = dict(self.draft["$defs"]["draft_tree"]["properties"])
        tree.pop("hash"), draft_tree.pop("hash")
        self.assertEqual(draft_tree, tree)


if __name__ == "__main__":
    unittest.main()
