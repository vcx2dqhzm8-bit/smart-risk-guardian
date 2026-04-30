"""
Smart Risk Guardian - 智能风控卫士
核心数据模型定义
"""
from datetime import datetime
from typing import Optional, List, Dict, Any
from enum import Enum
from pydantic import BaseModel, Field


class RiskLevel(str, Enum):
    """风险等级枚举"""
    CRITICAL = "critical"
    HIGH = "high"
    MEDIUM = "medium"
    LOW = "low"
    INFO = "info"


class RiskCategory(str, Enum):
    """风险类别枚举"""
    SECURITY = "security"           # 安全风险
    COMPLIANCE = "compliance"       # 合规风险
    FRAUD = "fraud"                 # 欺诈风险
    OPERATIONAL = "operational"     # 操作风险
    TECHNICAL = "technical"         # 技术风险
    REPUTATIONAL = "reputational"  # 声誉风险


class AuditStatus(str, Enum):
    """审计状态枚举"""
    PENDING = "pending"
    IN_PROGRESS = "in_progress"
    COMPLETED = "completed"
    FAILED = "failed"


class ControlMode(str, Enum):
    """风控模式枚举"""
    REALTIME = "realtime"           # 实时监控
    PERIODIC = "periodic"           # 定期巡检
    DEEP_AUDIT = "deep_audit"      # 深度审计


class RiskEvent(BaseModel):
    """风险事件模型"""
    id: str = Field(default_factory=lambda: f"risk_{datetime.now().strftime('%Y%m%d%H%M%S%f')}")
    title: str
    description: str
    category: RiskCategory
    level: RiskLevel
    source: str
    affected_assets: List[str] = Field(default_factory=list)
    indicators: Dict[str, Any] = Field(default_factory=dict)
    agent_metadata: Dict[str, Any] = Field(default_factory=dict)
    created_at: datetime = Field(default_factory=datetime.now)
    detected_at: Optional[datetime] = None
    status: str = "detected"
    tags: List[str] = Field(default_factory=list)


class RiskRule(BaseModel):
    """风控规则模型"""
    id: str = Field(default_factory=lambda: f"rule_{datetime.now().strftime('%Y%m%d%H%M%S%f')}")
    name: str
    description: str
    category: RiskCategory
    pattern: Dict[str, Any] = Field(default_factory=dict)
    conditions: List[Dict[str, Any]] = Field(default_factory=list)
    actions: List[str] = Field(default_factory=list)
    severity: RiskLevel
    enabled: bool = True
    created_at: datetime = Field(default_factory=datetime.now)
    updated_at: datetime = Field(default_factory=datetime.now)
    match_count: int = 0
    last_match_at: Optional[datetime] = None


class RiskAssessment(BaseModel):
    """风险评估模型"""
    id: str = Field(default_factory=lambda: f"assess_{datetime.now().strftime('%Y%m%d%H%M%S%f')}")
    risk_event_id: str
    score: float = 0.0
    impact_score: float = 0.0
    likelihood_score: float = 0.0
    affected_business_areas: List[str] = Field(default_factory=list)
    related_risks: List[str] = Field(default_factory=list)
    factors: Dict[str, Any] = Field(default_factory=dict)
    recommendations: List[str] = Field(default_factory=list)
    assessed_by: str = "Evaluator Agent"
    created_at: datetime = Field(default_factory=datetime.now)


class MitigationAction(BaseModel):
    """风险处置动作模型"""
    id: str = Field(default_factory=lambda: f"mit_{datetime.now().strftime('%Y%m%d%H%M%S%f')}")
    risk_event_id: str
    assessment_id: str
    action_type: str
    description: str
    priority: int = 1
    status: str = "pending"
    assigned_to: str = "Mitigator Agent"
    created_at: datetime = Field(default_factory=datetime.now)
    executed_at: Optional[datetime] = None
    result: Optional[Dict[str, Any]] = None


class AuditLog(BaseModel):
    """审计日志模型"""
    id: str = Field(default_factory=lambda: f"audit_{datetime.now().strftime('%Y%m%d%H%M%S%f')}")
    event_type: str
    agent_name: str
    action: str
    target_id: str
    target_type: str
    details: Dict[str, Any] = Field(default_factory=dict)
    status: AuditStatus = AuditStatus.PENDING
    timestamp: datetime = Field(default_factory=datetime.now)
    trace_chain: List[str] = Field(default_factory=list)
    user_id: Optional[str] = None
    session_id: Optional[str] = None


class TraceChain(BaseModel):
    """追溯链模型"""
    id: str = Field(default_factory=lambda: f"trace_{datetime.now().strftime('%Y%m%d%H%M%S%f')}")
    risk_event_id: str
    chain: List[Dict[str, Any]] = Field(default_factory=list)
    created_at: datetime = Field(default_factory=datetime.now)


class ControlTask(BaseModel):
    """风控任务模型"""
    id: str = Field(default_factory=lambda: f"task_{datetime.now().strftime('%Y%m%d%H%M%S%f')}")
    name: str
    description: str
    mode: ControlMode
    scope: List[str] = Field(default_factory=list)
    status: str = "pending"
    created_at: datetime = Field(default_factory=datetime.now)
    started_at: Optional[datetime] = None
    completed_at: Optional[datetime] = None
    results: Dict[str, Any] = Field(default_factory=dict)
    initiated_by: str = "System"


class AgentState(BaseModel):
    """Agent状态模型"""
    name: str
    status: str = "idle"
    current_task: Optional[str] = None
    tasks_completed: int = 0
    tasks_failed: int = 0
    last_active: datetime = Field(default_factory=datetime.now)
    capabilities: List[str] = Field(default_factory=list)
    metrics: Dict[str, Any] = Field(default_factory=dict)


class SystemMetrics(BaseModel):
    """系统指标模型"""
    total_risks_detected: int = 0
    critical_risks: int = 0
    high_risks: int = 0
    medium_risks: int = 0
    low_risks: int = 0
    resolved_risks: int = 0
    pending_risks: int = 0
    rules_count: int = 0
    active_rules: int = 0
    audit_logs_count: int = 0
    uptime_seconds: float = 0.0


class SlackNotification(BaseModel):
    """Slack通知模型"""
    webhook_url: str = Field(default="https://hooks.slack.com/services/PLACEHOLDER")
    channel: str = "#risk-alerts"
    username: str = "Risk Guardian Bot"
    text: str
    attachments: List[Dict[str, Any]] = Field(default_factory=list)
    severity: Optional[RiskLevel] = None
    timestamp: datetime = Field(default_factory=datetime.now)
