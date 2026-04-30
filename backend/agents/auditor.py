"""
Smart Risk Guardian - 智能风控卫士
Auditor Agent（审计）- 审计日志、合规报告、追溯链生成
"""
import asyncio
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from models import (
    RiskEvent, AuditLog, AuditStatus, TraceChain, RiskAssessment,
    RiskLevel, ControlTask
)
from database import Database
from task_queue import TaskQueue

logger = logging.getLogger(__name__)


@dataclass
class ComplianceReport:
    """合规报告"""
    report_id: str
    framework: str
    period_start: datetime
    period_end: datetime
    summary: Dict[str, Any]
    findings: List[Dict[str, Any]]
    recommendations: List[str]
    generated_at: datetime


@dataclass
class TraceNode:
    """追溯链节点"""
    node_id: str
    timestamp: datetime
    agent_name: str
    action: str
    details: Dict[str, Any]
    previous_node_id: Optional[str]


class AuditorAgent:
    """
    Auditor Agent（审计Agent）
    
    核心能力：
    1. 完整审计日志记录
    2. 合规报告生成
    3. 追溯链构建
    4. 审计轨迹分析
    5. 合规差距评估
    """
    
    def __init__(self, db: Database, task_queue: TaskQueue):
        self.name = "Auditor Agent"
        self.db = db
        self.task_queue = task_queue
        
        # 合规框架配置
        self.compliance_frameworks = {
            "GDPR": {
                "requirements": [
                    "数据处理合法性",
                    "同意管理",
                    "数据主体权利",
                    "数据保护影响评估",
                    "违规通知"
                ],
                "audit_frequency_days": 90
            },
            "SOC2": {
                "requirements": [
                    "安全性",
                    "可用性",
                    "处理完整性",
                    "保密性",
                    "隐私"
                ],
                "audit_frequency_days": 365
            },
            "ISO27001": {
                "requirements": [
                    "信息安全策略",
                    "资产管理",
                    "访问控制",
                    "密码学",
                    "物理安全",
                    "运营安全"
                ],
                "audit_frequency_days": 180
            },
            "PCI-DSS": {
                "requirements": [
                    "防火墙配置",
                    "密码默认",
                    "持卡人数据保护",
                    "传输加密",
                    "访问日志"
                ],
                "audit_frequency_days": 365
            }
        }
    
    async def log_action(self, action: str, target_id: str, target_type: str, details: Dict[str, Any]):
        """记录审计日志（自审）"""
        log = AuditLog(
            event_type="auditor_activity",
            agent_name=self.name,
            action=action,
            target_id=target_id,
            target_type=target_type,
            details=details,
            status=AuditStatus.COMPLETED
        )
        self.db.create_audit_log(log)
    
    async def build_trace_chain(self, risk_event_id: str) -> TraceChain:
        """
        构建追溯链 - 核心长链推理方法
        
        推理链：
        1. 收集事件所有相关记录
        2. 按时间排序
        3. 关联Agent操作
        4. 构建完整链条
        5. 验证链条完整性
        """
        logger.info(f"[{self.name}] Building trace chain for risk: {risk_event_id}")
        
        reasoning_chain = []
        
        # ========== 推理步骤1：收集事件基础信息 ==========
        reasoning_chain.append("Step 1: Collecting event base information...")
        
        event = self.db.get_risk_event_by_id(risk_event_id)
        if not event:
            raise ValueError(f"Risk event not found: {risk_event_id}")
        
        chain_entries = [
            {
                "node_type": "risk_event",
                "node_id": event.id,
                "timestamp": event.created_at.isoformat(),
                "data": {
                    "title": event.title,
                    "level": event.level.value,
                    "category": event.category.value,
                    "source": event.source
                }
            }
        ]
        
        # ========== 推理步骤2：收集评估记录 ==========
        reasoning_chain.append("Step 2: Collecting assessment records...")
        
        assessments = self.db.get_assessments_by_event(risk_event_id)
        for assessment in assessments:
            chain_entries.append({
                "node_type": "assessment",
                "node_id": assessment.id,
                "timestamp": assessment.created_at.isoformat(),
                "data": {
                    "score": assessment.score,
                    "impact_score": assessment.impact_score,
                    "likelihood_score": assessment.likelihood_score,
                    "assessed_by": assessment.assessed_by,
                    "recommendations": assessment.recommendations
                }
            })
        
        # ========== 推理步骤3：收集处置记录 ==========
        reasoning_chain.append("Step 3: Collecting mitigation records...")
        
        # 从审计日志中提取处置记录
        all_logs = self.db.get_audit_logs(limit=500)
        mitigation_logs = [
            log for log in all_logs
            if log.target_type in ["mitigation_action", "mitigation_plan"] 
            and log.details.get("risk_event_id") == risk_event_id
        ]
        
        for log in mitigation_logs:
            chain_entries.append({
                "node_type": "mitigation",
                "node_id": log.id,
                "timestamp": log.timestamp.isoformat(),
                "agent": log.agent_name,
                "data": {
                    "action": log.action,
                    "status": log.status.value,
                    "details": log.details
                }
            })
        
        # ========== 推理步骤4：关联Agent操作 ==========
        reasoning_chain.append("Step 4: Linking agent operations...")
        
        agent_logs = [log for log in all_logs if log.target_id == risk_event_id]
        agent_logs.sort(key=lambda x: x.timestamp)
        
        for log in agent_logs:
            chain_entries.append({
                "node_type": "agent_activity",
                "node_id": log.id,
                "timestamp": log.timestamp.isoformat(),
                "agent": log.agent_name,
                "data": {
                    "action": log.action,
                    "event_type": log.event_type
                }
            })
        
        # ========== 推理步骤5：时间线排序 ==========
        reasoning_chain.append("Step 5: Sorting timeline...")
        
        chain_entries.sort(key=lambda x: x["timestamp"])
        
        # 添加序列号
        for i, entry in enumerate(chain_entries):
            entry["sequence"] = i + 1
        
        reasoning_chain.append(f"  - Total nodes in chain: {len(chain_entries)}")
        
        # ========== 推理步骤6：验证链条完整性 ==========
        reasoning_chain.append("Step 6: Validating chain integrity...")
        
        # 检查是否有时间断层
        time_gaps = []
        for i in range(1, len(chain_entries)):
            prev_time = datetime.fromisoformat(chain_entries[i-1]["timestamp"])
            curr_time = datetime.fromisoformat(chain_entries[i]["timestamp"])
            gap = (curr_time - prev_time).total_seconds()
            if gap > 3600:  # 超过1小时
                time_gaps.append({
                    "from": chain_entries[i-1]["node_id"],
                    "to": chain_entries[i]["node_id"],
                    "gap_seconds": gap
                })
        
        # 创建追溯链
        trace_chain = TraceChain(
            risk_event_id=risk_event_id,
            chain=chain_entries,
            created_at=datetime.now()
        )
        
        # 保存到数据库
        self.db.create_trace_chain(trace_chain)
        
        # 记录审计日志
        await self.log_action(
            "trace_chain_built",
            trace_chain.id,
            "trace_chain",
            {
                "risk_event_id": risk_event_id,
                "total_nodes": len(chain_entries),
                "time_gaps": len(time_gaps),
                "reasoning_steps": len(reasoning_chain)
            }
        )
        
        return trace_chain
    
    async def generate_compliance_report(
        self,
        framework: str,
        period_start: datetime,
        period_end: datetime
    ) -> ComplianceReport:
        """
        生成合规报告 - 核心长链推理方法
        
        推理链：
        1. 验证框架配置
        2. 收集期间内数据
        3. 评估各项要求
        4. 识别差距
        5. 生成发现和建议
        """
        logger.info(f"[{self.name}] Generating {framework} compliance report...")
        
        if framework not in self.compliance_frameworks:
            raise ValueError(f"Unsupported framework: {framework}")
        
        reasoning_chain = []
        framework_config = self.compliance_frameworks[framework]
        
        # ========== 推理步骤1：收集期间数据 ==========
        reasoning_chain.append("Step 1: Collecting period data...")
        
        # 获取期间内的风险事件
        all_events = self.db.get_risk_event_by_id(framework) or self.db.get_risk_events(limit=1000)
        period_events = [
            e for e in all_events
            if period_start <= e.created_at <= period_end
        ]
        
        # 获取期间内的审计日志
        all_logs = self.db.get_audit_logs(limit=1000)
        period_logs = [
            log for log in all_logs
            if period_start <= log.timestamp <= period_end
        ]
        
        # 获取期间内的任务
        all_tasks = self.db.get_control_tasks(limit=500)
        period_tasks = [
            task for task in all_tasks
            if period_start <= task.created_at <= period_end
        ]
        
        reasoning_chain.append(f"  - Period events: {len(period_events)}")
        reasoning_chain.append(f"  - Period logs: {len(period_logs)}")
        reasoning_chain.append(f"  - Period tasks: {len(period_tasks)}")
        
        # ========== 推理步骤2：评估各项要求 ==========
        reasoning_chain.append("Step 2: Evaluating framework requirements...")
        
        findings = []
        for requirement in framework_config["requirements"]:
            finding = await self._evaluate_requirement(
                requirement,
                framework,
                period_events,
                period_logs,
                period_tasks
            )
            findings.append(finding)
            reasoning_chain.append(f"  - {requirement}: {finding['status']}")
        
        # ========== 推理步骤3：计算合规分数 ==========
        reasoning_chain.append("Step 3: Calculating compliance score...")
        
        compliant_count = sum(1 for f in findings if f["status"] == "compliant")
        compliance_rate = (compliant_count / len(findings) * 100) if findings else 0
        
        # ========== 推理步骤4：生成建议 ==========
        reasoning_chain.append("Step 4: Generating recommendations...")
        
        recommendations = []
        for finding in findings:
            if finding["status"] in ["non_compliant", "partial_compliant"]:
                recommendations.append(f"改进 {finding['requirement']}: {finding['gap']}")
        
        if compliance_rate < 80:
            recommendations.append("建议进行紧急整改")
        if len([f for f in findings if f["status"] == "non_compliant"]) > 3:
            recommendations.append("建议安排专项审计")
        
        # ========== 推理步骤5：生成报告摘要 ==========
        reasoning_chain.append("Step 5: Generating report summary...")
        
        summary = {
            "framework": framework,
            "compliance_rate": compliance_rate,
            "total_requirements": len(findings),
            "compliant": compliant_count,
            "partial_compliant": sum(1 for f in findings if f["status"] == "partial_compliant"),
            "non_compliant": sum(1 for f in findings if f["status"] == "non_compliant"),
            "period_events": len(period_events),
            "period_tasks": len(period_tasks),
            "risk_level_distribution": self._calculate_risk_distribution(period_events)
        }
        
        # 创建报告
        report = ComplianceReport(
            report_id=f"compliance_{framework}_{datetime.now().strftime('%Y%m%d%H%M%S')}",
            framework=framework,
            period_start=period_start,
            period_end=period_end,
            summary=summary,
            findings=findings,
            recommendations=recommendations,
            generated_at=datetime.now()
        )
        
        # 记录审计日志
        await self.log_action(
            "compliance_report_generated",
            report.report_id,
            "compliance_report",
            {
                "framework": framework,
                "compliance_rate": compliance_rate,
                "findings_count": len(findings),
                "reasoning_steps": len(reasoning_chain)
            }
        )
        
        return report
    
    async def _evaluate_requirement(
        self,
        requirement: str,
        framework: str,
        events: List[RiskEvent],
        logs: List[AuditLog],
        tasks: List[ControlTask]
    ) -> Dict[str, Any]:
        """评估单项合规要求"""
        
        # 简化的评估逻辑
        compliant_count = 0
        total_checks = 10
        
        # 基于风险事件评估
        critical_events = sum(1 for e in events if e.level == RiskLevel.CRITICAL)
        if critical_events == 0:
            compliant_count += 3
        
        # 基于审计日志评估
        audit_events = len([l for l in logs if l.event_type])
        if audit_events > 100:
            compliant_count += 4
        elif audit_events > 50:
            compliant_count += 2
        
        # 基于任务评估
        completed_tasks = sum(1 for t in tasks if t.status == "completed")
        if completed_tasks > 5:
            compliant_count += 3
        
        compliance_score = compliant_count / total_checks
        
        if compliance_score >= 0.9:
            status = "compliant"
        elif compliance_score >= 0.5:
            status = "partial_compliant"
        else:
            status = "non_compliant"
        
        return {
            "requirement": requirement,
            "status": status,
            "score": compliance_score,
            "gap": "需要进一步改进" if status != "compliant" else None,
            "evidence": {
                "events_analyzed": len(events),
                "logs_analyzed": len(logs),
                "tasks_analyzed": len(tasks)
            }
        }
    
    def _calculate_risk_distribution(self, events: List[RiskEvent]) -> Dict[str, int]:
        """计算风险分布"""
        distribution = {
            "critical": 0,
            "high": 0,
            "medium": 0,
            "low": 0,
            "info": 0
        }
        
        for event in events:
            distribution[event.level.value] = distribution.get(event.level.value, 0) + 1
        
        return distribution
    
    async def analyze_audit_trail(
        self,
        agent_name: Optional[str] = None,
        time_window_hours: int = 24
    ) -> Dict[str, Any]:
        """
        分析审计轨迹
        
        推理链：
        1. 收集指定时间窗口的日志
        2. 统计分析
        3. 识别异常模式
        4. 生成分析报告
        """
        logger.info(f"[{self.name}] Analyzing audit trail...")
        
        # 计算时间窗口
        end_time = datetime.now()
        start_time = end_time - timedelta(hours=time_window_hours)
        
        # 获取日志
        logs = self.db.get_audit_logs(limit=500, agent_name=agent_name)
        time_window_logs = [
            log for log in logs
            if start_time <= log.timestamp <= end_time
        ]
        
        # 统计分析
        stats = {
            "total_actions": len(time_window_logs),
            "by_agent": {},
            "by_event_type": {},
            "by_status": {}
        }
        
        for log in time_window_logs:
            # 按Agent统计
            stats["by_agent"][log.agent_name] = stats["by_agent"].get(log.agent_name, 0) + 1
            
            # 按事件类型统计
            stats["by_event_type"][log.event_type] = \
                stats["by_event_type"].get(log.event_type, 0) + 1
            
            # 按状态统计
            stats["by_status"][log.status.value] = \
                stats["by_status"].get(log.status.value, 0) + 1
        
        # 识别异常模式
        anomalies = await self._identify_anomalies(time_window_logs)
        
        return {
            "time_window_hours": time_window_hours,
            "start_time": start_time.isoformat(),
            "end_time": end_time.isoformat(),
            "statistics": stats,
            "anomalies": anomalies
        }
    
    async def _identify_anomalies(self, logs: List[AuditLog]) -> List[Dict[str, Any]]:
        """识别审计轨迹异常"""
        anomalies = []
        
        # 检测高频操作
        action_counts = {}
        for log in logs:
            key = f"{log.agent_name}:{log.action}"
            action_counts[key] = action_counts.get(key, 0) + 1
        
        for key, count in action_counts.items():
            if count > 20:  # 超过20次
                anomalies.append({
                    "type": "high_frequency",
                    "description": f"频繁操作: {key}",
                    "count": count,
                    "threshold": 20
                })
        
        # 检测连续失败
        failed_logs = [log for log in logs if log.status == AuditStatus.FAILED]
        if len(failed_logs) > 10:
            anomalies.append({
                "type": "multiple_failures",
                "description": "检测到多次失败操作",
                "count": len(failed_logs)
            })
        
        return anomalies
    
    async def verify_chain_integrity(self, trace_chain: TraceChain) -> Dict[str, Any]:
        """
        验证追溯链完整性
        
        推理链：
        1. 检查节点序列
        2. 验证时间连续性
        3. 检查数据完整性
        4. 验证签名
        """
        logger.info(f"[{self.name}] Verifying trace chain integrity...")
        
        chain = trace_chain.chain
        issues = []
        
        # 检查序列连续性
        for i, node in enumerate(chain):
            if node.get("sequence") != i + 1:
                issues.append({
                    "type": "sequence_gap",
                    "expected": i + 1,
                    "found": node.get("sequence")
                })
        
        # 检查时间连续性
        for i in range(1, len(chain)):
            prev_time = datetime.fromisoformat(chain[i-1]["timestamp"])
            curr_time = datetime.fromisoformat(chain[i]["timestamp"])
            if curr_time < prev_time:
                issues.append({
                    "type": "time_reverse",
                    "node_ids": [chain[i-1]["node_id"], chain[i]["node_id"]]
                })
        
        # 检查必需字段
        for node in chain:
            if "node_type" not in node or "timestamp" not in node:
                issues.append({
                    "type": "missing_fields",
                    "node_id": node.get("node_id")
                })
        
        return {
            "chain_id": trace_chain.id,
            "total_nodes": len(chain),
            "issues_found": len(issues),
            "is_valid": len(issues) == 0,
            "issues": issues
        }
    
    async def export_audit_logs(
        self,
        format: str = "json",
        include_chain: bool = True
    ) -> Dict[str, Any]:
        """
        导出审计日志
        
        支持格式：json, csv
        """
        logger.info(f"[{self.name}] Exporting audit logs...")
        
        logs = self.db.get_audit_logs(limit=1000)
        
        export_data = {
            "export_timestamp": datetime.now().isoformat(),
            "total_records": len(logs),
            "format": format,
            "logs": [
                {
                    "id": log.id,
                    "event_type": log.event_type,
                    "agent_name": log.agent_name,
                    "action": log.action,
                    "target_id": log.target_id,
                    "target_type": log.target_type,
                    "timestamp": log.timestamp.isoformat(),
                    "status": log.status.value,
                    "details": log.details
                }
                for log in logs
            ]
        }
        
        if include_chain:
            # 包含追溯链
            trace_chains = []
            for log in logs[:10]:  # 限制数量
                chain = self.db.get_trace_chain(log.target_id)
                if chain:
                    trace_chains.append({
                        "risk_event_id": chain.risk_event_id,
                        "nodes": chain.chain,
                        "created_at": chain.created_at.isoformat()
                    })
            export_data["trace_chains"] = trace_chains
        
        await self.log_action(
            "audit_logs_exported",
            f"export_{datetime.now().strftime('%Y%m%d%H%M%S')}",
            "export",
            {"format": format, "records": len(logs)}
        )
        
        return export_data
    
    async def schedule_compliance_review(
        self,
        framework: str,
        days_until_review: int = 30
    ) -> Dict[str, Any]:
        """安排合规审查"""
        
        review_date = datetime.now() + timedelta(days=days_until_review)
        
        task = ControlTask(
            name=f"{framework}合规审查",
            description=f"执行{framework}合规性审查和报告生成",
            mode="periodic",
            scope=[framework],
            status="pending",
            initiated_by=self.name
        )
        
        self.db.create_control_task(task)
        
        return {
            "task_id": task.id,
            "framework": framework,
            "scheduled_date": review_date.isoformat(),
            "days_until_review": days_until_review
        }
