"""Install dependencies in .runtime or an explicitly selected Python environment."""
import argparse
from pathlib import Path
import os
import subprocess
import sys

ROOT=Path(__file__).resolve().parent


def main(argv=None):
    parser=argparse.ArgumentParser(description='安装 Clash IP Checker 依赖')
    parser.add_argument('--current-env',action='store_true',
                        help='安装到当前 Python / Conda 环境，不创建 .runtime（禁止使用 Conda base）')
    args=parser.parse_args(argv)
    if args.current_env:
        conda_python=os.environ.get('CONDA_PYTHON_EXE')
        conda_prefix=os.environ.get('CONDA_PREFIX')
        prefix=Path(sys.prefix).resolve()
        if ((conda_python and prefix==Path(conda_python).resolve().parent)
                or (os.environ.get('CONDA_DEFAULT_ENV')=='base' and conda_prefix
                    and prefix==Path(conda_prefix).resolve())):
            parser.error('请先 conda activate 一个非 base 环境，再运行 python setup.py --current-env')
        python=Path(sys.executable)
    else:
        subprocess.check_call([sys.executable,'-m','venv',str(ROOT/'.runtime')])
        python=ROOT/'.runtime'/('Scripts/python.exe' if os.name=='nt' else 'bin/python')
    print(f'安装依赖所用的 Python：{python}',flush=True)
    subprocess.check_call([str(python),'-m','pip','install','--disable-pip-version-check',
                           '-r',str(ROOT/'requirements.txt')])
    if args.current_env:
        print('安装完成。在当前终端运行 python launch.py。')
    else:
        print(f'安装完成。在终端运行 "{python}" launch.py，或双击启动检测工具.cmd。')
    print('检测页面：http://127.0.0.1:38627/；Ctrl+C 退出。')
    return 0


if __name__=='__main__':
    raise SystemExit(main())

