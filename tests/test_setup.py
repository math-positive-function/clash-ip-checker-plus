import contextlib
import importlib.util
import io
import os
from pathlib import Path
import sys
import unittest
from unittest.mock import patch


ROOT=Path(__file__).resolve().parents[1]
spec=importlib.util.spec_from_file_location('checker_setup',ROOT/'setup.py')
installer=importlib.util.module_from_spec(spec)
spec.loader.exec_module(installer)


class SetupTests(unittest.TestCase):
    def test_current_env_installs_with_selected_interpreter_without_creating_venv(self):
        with patch.dict(os.environ,{},clear=True),patch.object(installer.subprocess,'check_call') as run:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(installer.main(['--current-env']),0)
        run.assert_called_once()
        command=run.call_args.args[0]
        self.assertEqual(command[:4],[str(Path(sys.executable)),'-m','pip','install'])
        self.assertEqual(command[-1],str(ROOT/'requirements.txt'))

    def test_current_env_refuses_conda_base_before_installing(self):
        env={'CONDA_PYTHON_EXE':str(Path(sys.prefix)/'python.exe'),
             'CONDA_PREFIX':sys.prefix,'CONDA_DEFAULT_ENV':'base'}
        with patch.dict(os.environ,env,clear=True),patch.object(installer.subprocess,'check_call') as run:
            with contextlib.redirect_stderr(io.StringIO()),self.assertRaises(SystemExit) as error:
                installer.main(['--current-env'])
        self.assertEqual(error.exception.code,2)
        run.assert_not_called()

    def test_local_runtime_is_used_even_when_parent_shell_is_conda_base(self):
        env={'CONDA_PYTHON_EXE':str(Path(sys.prefix)/'python.exe'),
             'CONDA_PREFIX':sys.prefix,'CONDA_DEFAULT_ENV':'base'}
        with patch.dict(os.environ,env,clear=True),patch.object(installer.subprocess,'check_call') as run:
            with contextlib.redirect_stdout(io.StringIO()):
                self.assertEqual(installer.main([]),0)
        calls=[call.args[0] for call in run.call_args_list]
        self.assertEqual(calls[0],[sys.executable,'-m','venv',str(ROOT/'.runtime')])
        expected=ROOT/'.runtime'/('Scripts/python.exe' if os.name=='nt' else 'bin/python')
        self.assertEqual(calls[1][0],str(expected))


if __name__=='__main__':unittest.main()
