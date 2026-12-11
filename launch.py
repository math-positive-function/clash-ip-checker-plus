"""Visible foreground launcher: Ctrl+C or closing its terminal stops the tool."""
from pathlib import Path
import os
import socket
import subprocess
import sys
from process_tree import ProcessTree

ROOT = Path(__file__).resolve().parent
REPO = ROOT
sys.path.insert(0, str(REPO))
from core.runtime_config import WEB_HOST, WEB_PORT

def main():
    print("Clash IP Checker — 终端模式", flush=True)
    print(f"当前 Python：{sys.executable}", flush=True)
    print(f"检测页面：http://{WEB_HOST}:{WEB_PORT}/", flush=True)
    print("退出方式：Ctrl+C，或关闭此终端窗口。", flush=True)
    print("服务和检测日志会直接显示在这里。\n", flush=True)
    try:
        with socket.socket() as probe:
            probe.bind((WEB_HOST, WEB_PORT))
    except OSError:
        print(f"{WEB_PORT} 端口已占用，请关闭已打开的检测工具终端后再启动。", flush=True)
        return 1

    tree = ProcessTree() if os.name == "nt" else None
    child = None
    try:
        child = subprocess.Popen(
            [sys.executable, "-u", "-B", "-X", "utf8", str(REPO / "web.py")],
            cwd=REPO, close_fds=True,
        )
        if tree:
            tree.add(child)
        try:
            return child.wait()
        except KeyboardInterrupt:
            print("\n正在停止检测工具…", flush=True)
            try:
                child.wait(timeout=10)
            except (subprocess.TimeoutExpired, KeyboardInterrupt):
                pass
            return 0
    except Exception as error:
        print("启动失败：" + str(error), flush=True)
        return 1
    finally:
        if tree:
            tree.close()
        if child and child.poll() is None:
            child.terminate()
            try:
                child.wait(timeout=5)
            except subprocess.TimeoutExpired:
                child.kill()
                child.wait()
        print("检测工具已退出。", flush=True)

if __name__ == "__main__":
    raise SystemExit(main())

