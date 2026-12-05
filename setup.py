"""Install the upstream application's dependencies in a local environment."""
from pathlib import Path
import os,subprocess,sys
ROOT=Path(__file__).resolve().parent
REPO=ROOT
subprocess.check_call([sys.executable,"-m","venv",str(ROOT/".runtime")])
python=ROOT/".runtime"/("Scripts/python.exe" if os.name=="nt" else "bin/python")
code="import os,runpy,sys; os.environ['PIP_CONFIG_FILE']=os.devnull; sys.argv=['pip','install','--no-cache-dir','--disable-pip-version-check','-r',sys.argv[1]]; runpy.run_module('pip',run_name='__main__')"
subprocess.check_call([str(python),"-B","-X","utf8","-c",code,str(REPO/"requirements.txt")])
print("安装完成。双击启动检测工具.cmd，打开 http://127.0.0.1:38627/。")

