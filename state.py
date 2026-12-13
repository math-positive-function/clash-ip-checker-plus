from typing import Dict, List, Optional
from core.ip_checker import IPChecker
import uuid
import copy

class AppState:
    def __init__(self):
        self.checker = IPChecker(headless=True)
        self.task = None
        self.active_runtime = None
        self.execution_mode = "parallel"
        self.run_config = {}
        self.task_id: Optional[str] = None
        self.is_running: bool = False
        self.nodes: List[Dict] = []
        self.original_yaml: Dict = {}
        self.progress: int = 0
        self.total: int = 0
        self.current_node: str = ""
        self.events: List[Dict] = []

    def begin_run(self, document, proxies, execution_mode, config=None):
        """Called only after validation and when no previous task is active."""
        self.checker.clear_cache()
        self.task=None
        self.active_runtime=None
        self.task_id=str(uuid.uuid4())
        self.execution_mode=execution_mode
        self.run_config=copy.deepcopy({'execution_mode':execution_mode,**(config or {})})
        self.is_running=True
        self.original_yaml=document
        self.events=[]
        self.progress=0
        self.current_node=''
        self.total=len(proxies)
        self.nodes=[{
            'id':index,'original_name':proxy['name'],'name':proxy['name'],
            'ip':'...','risk':'','error':'','human':'','bot':'','purity':None,'report':{},'type':'','native':'','source':'',
            'status':'pending','proxy_config':proxy,
        } for index,proxy in enumerate(proxies)]

# Global instance
state = AppState()
