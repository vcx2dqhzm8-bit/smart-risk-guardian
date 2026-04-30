"""
Smart Risk Guardian - 智能风控卫士
FastAPI 主程序入口
"""
import asyncio
import logging
from datetime import datetime
from contextlib import asynccontextmanager
from typing import List, Dict, Any, Optional

from fastapi import FastAPI, HTTPException, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.staticfiles import StaticFiles
from fastapi.responses import HTMLResponse, JSONResponse
from pydantic import BaseModel

from models import (
    RiskEvent, RiskRule, RiskAssessment, MitigationAction,
    AuditLog, ControlTask, SystemMetrics, RiskLevel, ControlMode
)
from database import Database
from task_queue import TaskQueue, get_task_queue, TaskPriority
from agents import (
    SentinelAgent, ScannerAgent, EvaluatorAgent,
    MitigatorAgent, AuditorAgent
)

# 配置日志
logging.basicConfig(
    level=logging.INFO,
    format='%(asctime)s - %(name)s - %(levelname)s - %(message)s'
)
logger = logging.getLogger(__name__)

# 全局变量
db: Database = None
task_queue: TaskQueue = None
agents: Dict[str, Any] = {}
start_time: datetime = None


@asynccontextmanager
async def lifespan(app: FastAPI):
    """应用生命周期管理"""
    global db, task_queue, agents, start_time
    
    logger.info("=" * 60)
    logger.info("Smart Risk Guardian - 智能风控卫士启动中...")
    logger.info("=" * 60)
    
    start_time = datetime.now()
    
    # 初始化数据库
    db = Database("risk_guardian.db")
    logger.info("✓ 数据库初始化完成")
    
    # 初始化任务队列
    task_queue = await get_task_queue()
    logger.info("✓ 任务队列初始化完成")
    
    # 初始化Agent
    agents = {
        "sentinel": SentinelAgent(db, task_queue),
        "scanner": ScannerAgent(db, task_queue),
        "evaluator": EvaluatorAgent(db, task_queue),
        "mitigator": MitigatorAgent(db, task_queue),
        "auditor": AuditorAgent(db, task_queue)
    }
    logger.info("✓ 5个Agent初始化完成")
    
    # 初始化扫描规则
    rules_count = await agents["scanner"].initialize_rules()
    logger.info(f"✓ 风控规则库初始化完成 ({rules_count} 条规则)")
    
    logger.info("=" * 60)
    logger.info("Smart Risk Guardian 启动完成!")
    logger.info("=" * 60)
    
    yield
    
    # 清理
    logger.info("正在关闭系统...")


# 创建FastAPI应用
app = FastAPI(
    title="Smart Risk Guardian",
    description="智能风控卫士 - 多Agent自动化风险管理系统",
    version="1.0.0",
    lifespan=lifespan
)

# 配置CORS
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ========== Pydantic模型 ==========

class EventCreate(BaseModel):
    title: str
    description: str
    category: str
    level: str
    source: str
    affected_assets: List[str] = []
    indicators: Dict[str, Any] = {}
    tags: List[str] = []


class RuleCreate(BaseModel):
    name: str
    description: str
    category: str
    pattern: Dict[str, Any] = {}
    conditions: List[Dict[str, Any]] = []
    actions: List[str] = []
    severity: str


class ScanRequest(BaseModel):
    event_data: Dict[str, Any]


class ControlTaskRequest(BaseModel):
    mode: str
    scope: List[str]
    priority: str = "normal"


class ComplianceReportRequest(BaseModel):
    framework: str
    period_start: str
    period_end: str


# ========== 健康检查 ==========

@app.get("/api/health")
async def health_check():
    """健康检查"""
    uptime = (datetime.now() - start_time).total_seconds() if start_time else 0
    return {
        "status": "healthy",
        "system": "Smart Risk Guardian",
        "version": "1.0.0",
        "uptime_seconds": uptime,
        "agents": list(agents.keys()),
        "queue_size": task_queue.get_queue_size() if task_queue else 0
    }


# ========== 风险事件接口 ==========

@app.get("/api/risks")
async def get_risks(limit: int = 100, status: Optional[str] = None):
    """获取风险事件列表"""
    events = db.get_risk_events(limit=limit, status=status)
    return {"total": len(events), "risks": [e.model_dump() for e in events]}


@app.get("/api/risks/{risk_id}")
async def get_risk(risk_id: str):
    """获取单个风险事件"""
    event = db.get_risk_event_by_id(risk_id)
    if not event:
        raise HTTPException(status_code=404, detail="Risk event not found")
    
    # 获取关联的评估
    assessments = db.get_assessments_by_event(risk_id)
    
    return {
        "risk": event.model_dump(),
        "assessments": [a.model_dump() for a in assessments]
    }


@app.post("/api/risks")
async def create_risk(event_data: EventCreate):
    """创建风险事件"""
    event = RiskEvent(
        title=event_data.title,
        description=event_data.description,
        category=event_data.category,
        level=event_data.level,
        source=event_data.source,
        affected_assets=event_data.affected_assets,
        indicators=event_data.indicators,
        detected_at=datetime.now(),
        tags=event_data.tags
    )
    
    db.create_risk_event(event)
    
    return {"status": "created", "risk": event.model_dump()}


# ========== 规则管理接口 ==========

@app.get("/api/rules")
async def get_rules(enabled_only: bool = False):
    """获取风控规则列表"""
    rules = db.get_risk_rules(enabled_only=enabled_only)
    return {"total": len(rules), "rules": [r.model_dump() for r in rules]}


@app.post("/api/rules")
async def create_rule(rule_data: RuleCreate):
    """创建风控规则"""
    from models import RiskRule, RiskCategory, RiskLevel
    
    rule = RiskRule(
        name=rule_data.name,
        description=rule_data.description,
        category=RiskCategory(rule_data.category),
        pattern=rule_data.pattern,
        conditions=rule_data.conditions,
        actions=rule_data.actions,
        severity=RiskLevel(rule_data.severity)
    )
    
    db.create_risk_rule(rule)
    
    return {"status": "created", "rule": rule.model_dump()}


# ========== Agent操作接口 ==========

@app.get("/api/agents")
async def get_agents():
    """获取所有Agent状态"""
    agent_states = db.get_agent_states()
    states = {s.name: s.model_dump() for s in agent_states}
    
    # 更新实时状态
    for name, agent in agents.items():
        state = agent.get_state()
        states[name] = state.model_dump()
    
    return {"agents": states}


@app.post("/api/agents/sentinel/assess")
async def assess_situation(scope: List[str] = None):
    """执行态势评估"""
    result = await agents["sentinel"].assess_situation(scope=scope)
    return {
        "overall_risk_level": result.overall_risk_level.value,
        "risk_trend": result.risk_trend,
        "active_threats": result.active_threats,
        "critical_assets_at_risk": result.critical_assets_at_risk,
        "recommended_mode": result.recommended_mode.value,
        "confidence_score": result.confidence_score,
        "reasoning_chain": result.reasoning_chain
    }


@app.post("/api/agents/scanner/scan")
async def scan_event(scan_request: ScanRequest):
    """扫描单个事件"""
    results = await agents["scanner"].scan_event(scan_request.event_data)
    
    matched_results = [r for r in results if r.matched]
    
    return {
        "rules_evaluated": len(results),
        "rules_matched": len(matched_results),
        "matched_rules": [
            {
                "rule_id": r.rule_id,
                "rule_name": r.rule_name,
                "match_details": r.match_details
            }
            for r in matched_results
        ]
    }


@app.post("/api/agents/evaluator/assess/{risk_id}")
async def assess_risk(risk_id: str):
    """评估风险事件"""
    event = db.get_risk_event_by_id(risk_id)
    if not event:
        raise HTTPException(status_code=404, detail="Risk event not found")
    
    assessment = await agents["evaluator"].assess_risk(event)
    
    return {"assessment": assessment.model_dump()}


@app.post("/api/agents/mitigator/mitigate/{risk_id}")
async def mitigate_risk(risk_id: str):
    """处置风险事件"""
    event = db.get_risk_event_by_id(risk_id)
    if not event:
        raise HTTPException(status_code=404, detail="Risk event not found")
    
    assessments = db.get_assessments_by_event(risk_id)
    if not assessments:
        raise HTTPException(status_code=400, detail="Risk must be assessed first")
    
    assessment = assessments[0]
    
    # 创建处置计划并执行
    plan = await agents["mitigator"].create_mitigation_plan(event, assessment)
    result = await agents["mitigator"].execute_mitigation_plan(plan, event)
    
    return {
        "plan_id": plan.plan_id,
        "execution_result": result
    }


@app.post("/api/agents/auditor/trace/{risk_id}")
async def build_trace_chain(risk_id: str):
    """构建追溯链"""
    chain = await agents["auditor"].build_trace_chain(risk_id)
    return {"trace_chain": chain.model_dump()}


@app.post("/api/agents/auditor/compliance-report")
async def generate_compliance_report(request: ComplianceReportRequest):
    """生成合规报告"""
    report = await agents["auditor"].generate_compliance_report(
        framework=request.framework,
        period_start=datetime.fromisoformat(request.period_start),
        period_end=datetime.fromisoformat(request.period_end)
    )
    
    return {
        "report_id": report.report_id,
        "framework": report.framework,
        "summary": report.summary,
        "findings": report.findings,
        "recommendations": report.recommendations,
        "generated_at": report.generated_at.isoformat()
    }


# ========== 控制任务接口 ==========

@app.get("/api/tasks")
async def get_tasks(limit: int = 50):
    """获取控制任务列表"""
    tasks = db.get_control_tasks(limit=limit)
    return {"total": len(tasks), "tasks": [t.model_dump() for t in tasks]}


@app.post("/api/tasks")
async def create_task(task_request: ControlTaskRequest):
    """创建控制任务"""
    priority_map = {
        "critical": TaskPriority.CRITICAL,
        "high": TaskPriority.HIGH,
        "normal": TaskPriority.NORMAL,
        "low": TaskPriority.LOW
    }
    
    priority = priority_map.get(task_request.priority, TaskPriority.NORMAL)
    mode = ControlMode(task_request.mode)
    
    task = await agents["sentinel"].schedule_control_task(
        mode=mode,
        scope=task_request.scope,
        priority=priority
    )
    
    return {"status": "created", "task": task.model_dump()}


# ========== 审计日志接口 ==========

@app.get("/api/audit-logs")
async def get_audit_logs(limit: int = 100, agent_name: Optional[str] = None):
    """获取审计日志"""
    logs = db.get_audit_logs(limit=limit, agent_name=agent_name)
    return {"total": len(logs), "logs": [l.model_dump() for l in logs]}


# ========== 系统指标接口 ==========

@app.get("/api/metrics")
async def get_metrics():
    """获取系统指标"""
    metrics = db.get_system_metrics()
    metrics.uptime_seconds = (datetime.now() - start_time).total_seconds() if start_time else 0
    return metrics.model_dump()


@app.get("/api/dashboard")
async def get_dashboard_data():
    """获取仪表盘数据"""
    metrics = db.get_system_metrics()
    metrics.uptime_seconds = (datetime.now() - start_time).total_seconds() if start_time else 0
    
    # 获取最近的风险事件
    recent_risks = db.get_risk_events(limit=10)
    
    # 获取最近的任务
    recent_tasks = db.get_control_tasks(limit=5)
    
    # 获取Agent状态
    agent_states = {}
    for name, agent in agents.items():
        state = agent.get_state()
        agent_states[name] = {
            "name": state.name,
            "status": state.status,
            "tasks_completed": state.tasks_completed,
            "tasks_failed": state.tasks_failed
        }
    
    return {
        "metrics": metrics.model_dump(),
        "recent_risks": [r.model_dump() for r in recent_risks],
        "recent_tasks": [t.model_dump() for t in recent_tasks],
        "agents": agent_states
    }


# ========== Slack通知接口（占位） ==========

class SlackNotificationRequest(BaseModel):
    text: str
    severity: Optional[str] = None
    channel: str = "#risk-alerts"


@app.post("/api/notifications/slack")
async def send_slack_notification(notification: SlackNotificationRequest):
    """
    发送Slack通知（占位实现）
    
    实际使用时需要配置真实的Slack Webhook URL
    """
    logger.info(f"[Slack Notification] Channel: {notification.channel}")
    logger.info(f"[Slack Notification] Severity: {notification.severity}")
    logger.info(f"[Slack Notification] Text: {notification.text}")
    
    # 模拟发送
    return {
        "status": "sent",
        "channel": notification.channel,
        "webhook_url": "https://hooks.slack.com/services/PLACEHOLDER",
        "message": notification.text,
        "timestamp": datetime.now().isoformat(),
        "note": "This is a placeholder - configure real Slack webhook for actual notifications"
    }


# ========== 批量操作接口 ==========

@app.post("/api/batch/scan")
async def batch_scan(events: List[Dict[str, Any]]):
    """批量扫描事件"""
    result = await agents["scanner"].batch_scan(events)
    return result


@app.post("/api/batch/assess")
async def batch_assess(event_ids: List[str]):
    """批量评估风险"""
    assessments = await agents["evaluator"].batch_assess(event_ids)
    return {"total": len(assessments), "assessments": [a.model_dump() for a in assessments]}


# ========== 前端路由 ==========

@app.get("/")
async def root():
    """返回前端页面"""
    try:
        with open("frontend/index.html", "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    except FileNotFoundError:
        return JSONResponse(
            content={"message": "Frontend not found", "api_docs": "/docs"},
            status_code=404
        )


@app.get("/dashboard")
async def dashboard():
    """仪表盘页面"""
    try:
        with open("frontend/index.html", "r", encoding="utf-8") as f:
            return HTMLResponse(content=f.read())
    except FileNotFoundError:
        return JSONResponse(
            content={"message": "Frontend not found"},
            status_code=404
        )


# 运行服务器
if __name__ == "__main__":
    import uvicorn
    uvicorn.run(app, host="0.0.0.0", port=8000)
