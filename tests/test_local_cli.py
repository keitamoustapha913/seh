import os
from pathlib import Path
import subprocess
import sys
from tempfile import TemporaryDirectory
import unittest


class LocalCLI(unittest.TestCase):
    def test_help_points_to_the_markdown_picker(self):
        with TemporaryDirectory() as root:
            state = Path(root) / 'state'
            result = subprocess.run(
                [sys.executable, '-m', 'seh', '--help'], cwd=root, text=True,
                stdin=subprocess.DEVNULL, capture_output=True,
                env={**os.environ, 'SEH_STATE_DIR': str(state)}, check=True,
            )
            self.assertIn('Markdown', result.stdout)
            self.assertIn('@', result.stdout)
            self.assertFalse(state.exists())

    def test_imports_markdown_and_preserves_its_contents(self):
        from seh.application import Service
        from seh.general_compilation import manifest
        from seh.store import Store

        with TemporaryDirectory() as root:
            folder = Path(root)
            path = folder / 'requirements.md'
            path.write_text('# Calculator\n\nAdd the given numbers.\n', encoding='utf-8')
            service = Service(folder / 'state.sqlite3')
            run = service.import_path(path)
            self.assertEqual(service.projection(run)['run'], run)
            with Store.open_readonly(service.path) as store:
                _, inventory = manifest(store, run)
                [document] = inventory['documents']
                self.assertEqual(document['path'], path.name)
                self.assertEqual(store.artifact(document['source_ref'], 'source'), path.read_bytes())
