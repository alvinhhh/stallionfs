"""Checkout creation-policy declarations must describe the importer source bytes."""
import ast
import hashlib
from pathlib import Path
import unittest


SOURCE = Path(__file__).resolve().parents[1]


class CreationBudgetPackage(unittest.TestCase):
    def test_packaged_observer_fits_the_signed_source_limit(self):
        observer = SOURCE / 'filesystem/fskit/maintenance_observer.py'
        self.assertLessEqual(len(observer.read_bytes()), 128 * 1024)

    def test_request_and_observer_pin_actual_importer_sources(self):
        expected = {
            'policy': 'finite-traversal-v2-derived',
            'header_sha256': hashlib.sha256((SOURCE / 'stallionfs/_native_import.h').read_bytes()).hexdigest(),
            'implementation_sha256': hashlib.sha256((SOURCE / 'stallionfs/_native_import.c').read_bytes()).hexdigest(),
        }
        for relative in ('stallionfs/_native_create_request.py', 'filesystem/fskit/maintenance_observer.py'):
            with self.subTest(source=relative):
                module = ast.parse((SOURCE / relative).read_bytes(), filename=relative)
                declarations = [node.value for node in module.body if isinstance(node, ast.Assign)
                                and any(isinstance(target, ast.Name) and target.id == 'DEFAULT_BUDGET'
                                        for target in node.targets)]
                self.assertEqual(len(declarations), 1)
                self.assertIsInstance(declarations[0], ast.Dict)
                self.assertEqual(ast.literal_eval(declarations[0]), expected)
