"""
Smart Risk Guardian - 智能风控卫士
SQLite数据库管理模块
"""
import sqlite3
import json
from datetime import datetime
from typing import List, Dict, Any, Optional
from contextlib import contextmanager
from pathlib import Path

from models import (
    RiskEvent, RiskRule, RiskAssessment, MitigationAction,
    AuditLog, TraceChain, ControlTask, AgentState, SystemMetrics,
    RiskCategory, RiskLevel, AuditStatus, ControlMode
)


class Database:
    """SQLite数据库管理类"""
    
    def __init__(self, db_path: str = "risk_guardian.db"):
        self.db_path = db_path
        self._init_database()
    
    @contextmanager
    def get_connection(self):
        """获取数据库连接的上下文管理器"""
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row
        try:
            yield conn
            conn.commit()
        except Exception as e:
            conn.rollback()
            raise e
        finally:
            conn.close()
    
    def _init_database(self):
        """初始化数据库表结构"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # 风险事件表
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS risk_events (
                    id TEXT PRIMARY KEY,
                    title TEXT NOT NULL,
                    description TEXT,
                    category TEXT NOT NULL,
                    level TEXT NOT NULL,
                    source TEXT,
                    affected_assets TEXT DEFAULT '[]',
                    indicators TEXT DEFAULT '{}',
                    agent_metadata TEXT DEFAULT '{}',
                    created_at TEXT NOT NULL,
                    detected_at TEXT,
                    status TEXT DEFAULT 'detected',
                    tags TEXT DEFAULT '[]'
                )
            """)
            
            # 风控规则表
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS risk_rules (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT,
                    category TEXT NOT NULL,
                    pattern TEXT DEFAULT '{}',
                    conditions TEXT DEFAULT '[]',
                    actions TEXT DEFAULT '[]',
                    severity TEXT NOT NULL,
                    enabled INTEGER DEFAULT 1,
                    created_at TEXT NOT NULL,
                    updated_at TEXT NOT NULL,
                    match_count INTEGER DEFAULT 0,
                    last_match_at TEXT
                )
            """)
            
            # 风险评估表
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS risk_assessments (
                    id TEXT PRIMARY KEY,
                    risk_event_id TEXT NOT NULL,
                    score REAL DEFAULT 0.0,
                    impact_score REAL DEFAULT 0.0,
                    likelihood_score REAL DEFAULT 0.0,
                    affected_business_areas TEXT DEFAULT '[]',
                    related_risks TEXT DEFAULT '[]',
                    factors TEXT DEFAULT '{}',
                    recommendations TEXT DEFAULT '[]',
                    assessed_by TEXT,
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (risk_event_id) REFERENCES risk_events(id)
                )
            """)
            
            # 风险处置表
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS mitigation_actions (
                    id TEXT PRIMARY KEY,
                    risk_event_id TEXT NOT NULL,
                    assessment_id TEXT NOT NULL,
                    action_type TEXT NOT NULL,
                    description TEXT,
                    priority INTEGER DEFAULT 1,
                    status TEXT DEFAULT 'pending',
                    assigned_to TEXT,
                    created_at TEXT NOT NULL,
                    executed_at TEXT,
                    result TEXT,
                    FOREIGN KEY (risk_event_id) REFERENCES risk_events(id),
                    FOREIGN KEY (assessment_id) REFERENCES risk_assessments(id)
                )
            """)
            
            # 审计日志表
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS audit_logs (
                    id TEXT PRIMARY KEY,
                    event_type TEXT NOT NULL,
                    agent_name TEXT NOT NULL,
                    action TEXT NOT NULL,
                    target_id TEXT NOT NULL,
                    target_type TEXT NOT NULL,
                    details TEXT DEFAULT '{}',
                    status TEXT DEFAULT 'pending',
                    timestamp TEXT NOT NULL,
                    trace_chain TEXT DEFAULT '[]',
                    user_id TEXT,
                    session_id TEXT
                )
            """)
            
            # 追溯链表
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS trace_chains (
                    id TEXT PRIMARY KEY,
                    risk_event_id TEXT NOT NULL,
                    chain TEXT DEFAULT '[]',
                    created_at TEXT NOT NULL,
                    FOREIGN KEY (risk_event_id) REFERENCES risk_events(id)
                )
            """)
            
            # 风控任务表
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS control_tasks (
                    id TEXT PRIMARY KEY,
                    name TEXT NOT NULL,
                    description TEXT,
                    mode TEXT NOT NULL,
                    scope TEXT DEFAULT '[]',
                    status TEXT DEFAULT 'pending',
                    created_at TEXT NOT NULL,
                    started_at TEXT,
                    completed_at TEXT,
                    results TEXT DEFAULT '{}',
                    initiated_by TEXT
                )
            """)
            
            # Agent状态表
            cursor.execute("""
                CREATE TABLE IF NOT EXISTS agent_states (
                    name TEXT PRIMARY KEY,
                    status TEXT DEFAULT 'idle',
                    current_task TEXT,
                    tasks_completed INTEGER DEFAULT 0,
                    tasks_failed INTEGER DEFAULT 0,
                    last_active TEXT NOT NULL,
                    capabilities TEXT DEFAULT '[]',
                    metrics TEXT DEFAULT '{}'
                )
            """)
            
            # 创建索引
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_risk_events_level ON risk_events(level)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_risk_events_category ON risk_events(category)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_risk_events_status ON risk_events(status)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_timestamp ON audit_logs(timestamp)")
            cursor.execute("CREATE INDEX IF NOT EXISTS idx_audit_logs_agent ON audit_logs(agent_name)")
            
            conn.commit()
    
    # ========== 风险事件操作 ==========
    
    def create_risk_event(self, event: RiskEvent) -> RiskEvent:
        """创建风险事件"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO risk_events 
                (id, title, description, category, level, source, affected_assets, 
                 indicators, agent_metadata, created_at, detected_at, status, tags)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                event.id,
                event.title,
                event.description,
                event.category.value,
                event.level.value,
                event.source,
                json.dumps(event.affected_assets),
                json.dumps(event.indicators),
                json.dumps(event.agent_metadata),
                event.created_at.isoformat(),
                event.detected_at.isoformat() if event.detected_at else None,
                event.status,
                json.dumps(event.tags)
            ))
        return event
    
    def get_risk_events(self, limit: int = 100, status: Optional[str] = None) -> List[RiskEvent]:
        """获取风险事件列表"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if status:
                cursor.execute("""
                    SELECT * FROM risk_events 
                    WHERE status = ? 
                    ORDER BY created_at DESC 
                    LIMIT ?
                """, (status, limit))
            else:
                cursor.execute("SELECT * FROM risk_events ORDER BY created_at DESC LIMIT ?", (limit,))
            
            rows = cursor.fetchall()
            return [self._row_to_risk_event(row) for row in rows]
    
    def get_risk_event_by_id(self, event_id: str) -> Optional[RiskEvent]:
        """根据ID获取风险事件"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM risk_events WHERE id = ?", (event_id,))
            row = cursor.fetchone()
            return self._row_to_risk_event(row) if row else None
    
    def update_risk_event_status(self, event_id: str, status: str):
        """更新风险事件状态"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("UPDATE risk_events SET status = ? WHERE id = ?", (status, event_id))
    
    def _row_to_risk_event(self, row: sqlite3.Row) -> RiskEvent:
        """将数据库行转换为RiskEvent对象"""
        from models import RiskCategory, RiskLevel
        return RiskEvent(
            id=row['id'],
            title=row['title'],
            description=row['description'],
            category=RiskCategory(row['category']),
            level=RiskLevel(row['level']),
            source=row['source'],
            affected_assets=json.loads(row['affected_assets']),
            indicators=json.loads(row['indicators']),
            agent_metadata=json.loads(row['agent_metadata']),
            created_at=datetime.fromisoformat(row['created_at']),
            detected_at=datetime.fromisoformat(row['detected_at']) if row['detected_at'] else None,
            status=row['status'],
            tags=json.loads(row['tags'])
        )
    
    # ========== 风控规则操作 ==========
    
    def create_risk_rule(self, rule: RiskRule) -> RiskRule:
        """创建风控规则"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO risk_rules 
                (id, name, description, category, pattern, conditions, actions,
                 severity, enabled, created_at, updated_at, match_count, last_match_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                rule.id,
                rule.name,
                rule.description,
                rule.category.value,
                json.dumps(rule.pattern),
                json.dumps(rule.conditions),
                json.dumps(rule.actions),
                rule.severity.value,
                1 if rule.enabled else 0,
                rule.created_at.isoformat(),
                rule.updated_at.isoformat(),
                rule.match_count,
                rule.last_match_at.isoformat() if rule.last_match_at else None
            ))
        return rule
    
    def get_risk_rules(self, enabled_only: bool = False) -> List[RiskRule]:
        """获取风控规则列表"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if enabled_only:
                cursor.execute("SELECT * FROM risk_rules WHERE enabled = 1 ORDER BY created_at DESC")
            else:
                cursor.execute("SELECT * FROM risk_rules ORDER BY created_at DESC")
            
            rows = cursor.fetchall()
            return [self._row_to_risk_rule(row) for row in rows]
    
    def update_rule_match(self, rule_id: str):
        """更新规则匹配计数"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE risk_rules 
                SET match_count = match_count + 1, last_match_at = ?
                WHERE id = ?
            """, (datetime.now().isoformat(), rule_id))
    
    def _row_to_risk_rule(self, row: sqlite3.Row) -> RiskRule:
        """将数据库行转换为RiskRule对象"""
        from models import RiskCategory, RiskLevel
        return RiskRule(
            id=row['id'],
            name=row['name'],
            description=row['description'],
            category=RiskCategory(row['category']),
            pattern=json.loads(row['pattern']),
            conditions=json.loads(row['conditions']),
            actions=json.loads(row['actions']),
            severity=RiskLevel(row['severity']),
            enabled=bool(row['enabled']),
            created_at=datetime.fromisoformat(row['created_at']),
            updated_at=datetime.fromisoformat(row['updated_at']),
            match_count=row['match_count'],
            last_match_at=datetime.fromisoformat(row['last_match_at']) if row['last_match_at'] else None
        )
    
    # ========== 风险评估操作 ==========
    
    def create_risk_assessment(self, assessment: RiskAssessment) -> RiskAssessment:
        """创建风险评估"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO risk_assessments 
                (id, risk_event_id, score, impact_score, likelihood_score,
                 affected_business_areas, related_risks, factors, recommendations,
                 assessed_by, created_at)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                assessment.id,
                assessment.risk_event_id,
                assessment.score,
                assessment.impact_score,
                assessment.likelihood_score,
                json.dumps(assessment.affected_business_areas),
                json.dumps(assessment.related_risks),
                json.dumps(assessment.factors),
                json.dumps(assessment.recommendations),
                assessment.assessed_by,
                assessment.created_at.isoformat()
            ))
        return assessment
    
    def get_assessments_by_event(self, event_id: str) -> List[RiskAssessment]:
        """获取事件的所有评估"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM risk_assessments WHERE risk_event_id = ?", (event_id,))
            rows = cursor.fetchall()
            return [self._row_to_risk_assessment(row) for row in rows]
    
    def _row_to_risk_assessment(self, row: sqlite3.Row) -> RiskAssessment:
        """将数据库行转换为RiskAssessment对象"""
        return RiskAssessment(
            id=row['id'],
            risk_event_id=row['risk_event_id'],
            score=row['score'],
            impact_score=row['impact_score'],
            likelihood_score=row['likelihood_score'],
            affected_business_areas=json.loads(row['affected_business_areas']),
            related_risks=json.loads(row['related_risks']),
            factors=json.loads(row['factors']),
            recommendations=json.loads(row['recommendations']),
            assessed_by=row['assessed_by'],
            created_at=datetime.fromisoformat(row['created_at'])
        )
    
    # ========== 风险处置操作 ==========
    
    def create_mitigation_action(self, action: MitigationAction) -> MitigationAction:
        """创建风险处置动作"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO mitigation_actions 
                (id, risk_event_id, assessment_id, action_type, description,
                 priority, status, assigned_to, created_at, executed_at, result)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                action.id,
                action.risk_event_id,
                action.assessment_id,
                action.action_type,
                action.description,
                action.priority,
                action.status,
                action.assigned_to,
                action.created_at.isoformat(),
                action.executed_at.isoformat() if action.executed_at else None,
                json.dumps(action.result) if action.result else None
            ))
        return action
    
    def update_mitigation_status(self, action_id: str, status: str, result: Optional[Dict] = None):
        """更新处置动作状态"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if status == "completed" or status == "executed":
                cursor.execute("""
                    UPDATE mitigation_actions 
                    SET status = ?, executed_at = ?, result = ?
                    WHERE id = ?
                """, (status, datetime.now().isoformat(), json.dumps(result) if result else None, action_id))
            else:
                cursor.execute("UPDATE mitigation_actions SET status = ? WHERE id = ?", (status, action_id))
    
    def get_pending_mitigations(self) -> List[MitigationAction]:
        """获取待处理的处置动作"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT * FROM mitigation_actions 
                WHERE status = 'pending' 
                ORDER BY priority ASC, created_at ASC
            """)
            rows = cursor.fetchall()
            return [self._row_to_mitigation_action(row) for row in rows]
    
    def _row_to_mitigation_action(self, row: sqlite3.Row) -> MitigationAction:
        """将数据库行转换为MitigationAction对象"""
        return MitigationAction(
            id=row['id'],
            risk_event_id=row['risk_event_id'],
            assessment_id=row['assessment_id'],
            action_type=row['action_type'],
            description=row['description'],
            priority=row['priority'],
            status=row['status'],
            assigned_to=row['assigned_to'],
            created_at=datetime.fromisoformat(row['created_at']),
            executed_at=datetime.fromisoformat(row['executed_at']) if row['executed_at'] else None,
            result=json.loads(row['result']) if row['result'] else None
        )
    
    # ========== 审计日志操作 ==========
    
    def create_audit_log(self, log: AuditLog) -> AuditLog:
        """创建审计日志"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO audit_logs 
                (id, event_type, agent_name, action, target_id, target_type,
                 details, status, timestamp, trace_chain, user_id, session_id)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                log.id,
                log.event_type,
                log.agent_name,
                log.action,
                log.target_id,
                log.target_type,
                json.dumps(log.details),
                log.status.value,
                log.timestamp.isoformat(),
                json.dumps(log.trace_chain),
                log.user_id,
                log.session_id
            ))
        return log
    
    def get_audit_logs(self, limit: int = 100, agent_name: Optional[str] = None) -> List[AuditLog]:
        """获取审计日志"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if agent_name:
                cursor.execute("""
                    SELECT * FROM audit_logs 
                    WHERE agent_name = ?
                    ORDER BY timestamp DESC 
                    LIMIT ?
                """, (agent_name, limit))
            else:
                cursor.execute("SELECT * FROM audit_logs ORDER BY timestamp DESC LIMIT ?", (limit,))
            
            rows = cursor.fetchall()
            return [self._row_to_audit_log(row) for row in rows]
    
    def _row_to_audit_log(self, row: sqlite3.Row) -> AuditLog:
        """将数据库行转换为AuditLog对象"""
        from models import AuditStatus
        return AuditLog(
            id=row['id'],
            event_type=row['event_type'],
            agent_name=row['agent_name'],
            action=row['action'],
            target_id=row['target_id'],
            target_type=row['target_type'],
            details=json.loads(row['details']),
            status=AuditStatus(row['status']),
            timestamp=datetime.fromisoformat(row['timestamp']),
            trace_chain=json.loads(row['trace_chain']),
            user_id=row['user_id'],
            session_id=row['session_id']
        )
    
    # ========== 追溯链操作 ==========
    
    def create_trace_chain(self, trace: TraceChain) -> TraceChain:
        """创建追溯链"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO trace_chains (id, risk_event_id, chain, created_at)
                VALUES (?, ?, ?, ?)
            """, (
                trace.id,
                trace.risk_event_id,
                json.dumps(trace.chain),
                trace.created_at.isoformat()
            ))
        return trace
    
    def get_trace_chain(self, event_id: str) -> Optional[TraceChain]:
        """获取事件的追溯链"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM trace_chains WHERE risk_event_id = ?", (event_id,))
            row = cursor.fetchone()
            if row:
                return TraceChain(
                    id=row['id'],
                    risk_event_id=row['risk_event_id'],
                    chain=json.loads(row['chain']),
                    created_at=datetime.fromisoformat(row['created_at'])
                )
            return None
    
    def append_to_trace_chain(self, event_id: str, entry: Dict[str, Any]):
        """追加追溯链条目"""
        trace = self.get_trace_chain(event_id)
        if trace:
            trace.chain.append(entry)
            with self.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("""
                    UPDATE trace_chains SET chain = ? WHERE risk_event_id = ?
                """, (json.dumps(trace.chain), event_id))
    
    # ========== 风控任务操作 ==========
    
    def create_control_task(self, task: ControlTask) -> ControlTask:
        """创建风控任务"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO control_tasks 
                (id, name, description, mode, scope, status, created_at,
                 started_at, completed_at, results, initiated_by)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                task.id,
                task.name,
                task.description,
                task.mode.value,
                json.dumps(task.scope),
                task.status,
                task.created_at.isoformat(),
                task.started_at.isoformat() if task.started_at else None,
                task.completed_at.isoformat() if task.completed_at else None,
                json.dumps(task.results),
                task.initiated_by
            ))
        return task
    
    def update_control_task(self, task_id: str, status: str, results: Optional[Dict] = None):
        """更新风控任务"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            now = datetime.now().isoformat()
            if status == "in_progress":
                cursor.execute("""
                    UPDATE control_tasks 
                    SET status = ?, started_at = ?
                    WHERE id = ?
                """, (status, now, task_id))
            elif status == "completed":
                cursor.execute("""
                    UPDATE control_tasks 
                    SET status = ?, completed_at = ?, results = ?
                    WHERE id = ?
                """, (status, now, json.dumps(results) if results else '{}', task_id))
            else:
                cursor.execute("UPDATE control_tasks SET status = ? WHERE id = ?", (status, task_id))
    
    def get_control_tasks(self, limit: int = 50) -> List[ControlTask]:
        """获取风控任务列表"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM control_tasks ORDER BY created_at DESC LIMIT ?", (limit,))
            rows = cursor.fetchall()
            return [self._row_to_control_task(row) for row in rows]
    
    def _row_to_control_task(self, row: sqlite3.Row) -> ControlTask:
        """将数据库行转换为ControlTask对象"""
        from models import ControlMode
        return ControlTask(
            id=row['id'],
            name=row['name'],
            description=row['description'],
            mode=ControlMode(row['mode']),
            scope=json.loads(row['scope']),
            status=row['status'],
            created_at=datetime.fromisoformat(row['created_at']),
            started_at=datetime.fromisoformat(row['started_at']) if row['started_at'] else None,
            completed_at=datetime.fromisoformat(row['completed_at']) if row['completed_at'] else None,
            results=json.loads(row['results']),
            initiated_by=row['initiated_by']
        )
    
    # ========== Agent状态操作 ==========
    
    def update_agent_state(self, state: AgentState):
        """更新Agent状态"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT OR REPLACE INTO agent_states 
                (name, status, current_task, tasks_completed, tasks_failed,
                 last_active, capabilities, metrics)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (
                state.name,
                state.status,
                state.current_task,
                state.tasks_completed,
                state.tasks_failed,
                state.last_active.isoformat(),
                json.dumps(state.capabilities),
                json.dumps(state.metrics)
            ))
    
    def get_agent_states(self) -> List[AgentState]:
        """获取所有Agent状态"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM agent_states")
            rows = cursor.fetchall()
            return [self._row_to_agent_state(row) for row in rows]
    
    def _row_to_agent_state(self, row: sqlite3.Row) -> AgentState:
        """将数据库行转换为AgentState对象"""
        return AgentState(
            name=row['name'],
            status=row['status'],
            current_task=row['current_task'],
            tasks_completed=row['tasks_completed'],
            tasks_failed=row['tasks_failed'],
            last_active=datetime.fromisoformat(row['last_active']),
            capabilities=json.loads(row['capabilities']),
            metrics=json.loads(row['metrics'])
        )
    
    # ========== 系统指标 ==========
    
    def get_system_metrics(self) -> SystemMetrics:
        """获取系统指标"""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # 获取各等级风险数量
            cursor.execute("SELECT COUNT(*) FROM risk_events WHERE level = 'critical'")
            critical = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM risk_events WHERE level = 'high'")
            high = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM risk_events WHERE level = 'medium'")
            medium = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM risk_events WHERE level = 'low'")
            low = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM risk_events")
            total = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM risk_events WHERE status = 'resolved'")
            resolved = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM risk_events WHERE status != 'resolved'")
            pending = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM risk_rules")
            rules_count = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM risk_rules WHERE enabled = 1")
            active_rules = cursor.fetchone()[0]
            
            cursor.execute("SELECT COUNT(*) FROM audit_logs")
            audit_logs_count = cursor.fetchone()[0]
            
            return SystemMetrics(
                total_risks_detected=total,
                critical_risks=critical,
                high_risks=high,
                medium_risks=medium,
                low_risks=low,
                resolved_risks=resolved,
                pending_risks=pending,
                rules_count=rules_count,
                active_rules=active_rules,
                audit_logs_count=audit_logs_count
            )
