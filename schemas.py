from pydantic import BaseModel, Field
from typing import Dict, Any, List

class StartRequest(BaseModel):
    yaml_content: str
    config: Dict[str, Any] = {}

class UpdateNodeRequest(BaseModel):
    name: str

class ExportRequest(BaseModel):
    node_ids: List[int]
    profile_name: str = '节点检测结果'
    risk_threshold: float = Field(default=20,ge=0,le=100,allow_inf_nan=False)
    preserve_unselected: bool = False

class RecheckRequest(BaseModel):
    config: Dict[str, Any] = {}
