"""
Smart Risk Guardian - 智能风控卫士
Sentinel Agent（哨兵）- 长链推理，风险态势感知与策略调度
"""
import asyncio
import logging
from datetime import datetime
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from models import (
    RiskEvent, RiskLevel, RiskCategory, ControlMode, ControlTask,
    AgentState, SystemMetrics, AuditLog, AuditStatus
)
from database import Database
from task_queue import TaskQueue, TaskPriority

logger = logging.getLogger(__name__)


@dataclass
class ThreatIntel:
    """威胁情报数据"""
    source: str
    threat_type: str
    indicators: List[str]
    severity: RiskLevel
    confidence: float
    last_updated: datetime


@dataclass
class SituationAssessment:
    """态势评估结果"""
    overall_risk_level: RiskLevel
    risk_trend: str  # increasing, stable, decreasing
    active_threats: int
    critical_assets_at_risk: List[str]
    recommended_mode: ControlMode
    reasoning_chain: List[str]
    confidence_score: float


class SentinelAgent:
    """
    Sentinel Agent（哨兵Agent）
    
    核心能力：
    1. 长链推理 - 多层次风险态势感知
    2. 威胁情报整合与分析
    3. 智能策略调度
    4. 风险趋势预测
    """
    
    def __init__(self, db: Database, task_queue: TaskQueue):
        self.name = "Sentinel Agent"
        self.db = db
        self.task_queue = task_queue
        self.state = AgentState(
            name=self.name,
            status="idle",
            capabilities=[
                "threat_intelligence",
                "situation_assessment",
                "strategy_scheduling",
                "risk_prediction",
                "pattern_recognition"
            ],
            metrics={
                "assessments_completed": 0,
                "threats_identified": 0,
                "strategies_scheduled": 0
            }
        )
        self.threat_intel: Dict[str, ThreatIntel] = {}
        self._init_threat_intel()
    
    def _init_threat_intel(self):
        """初始化威胁情报库"""
        # 模拟威胁情报数据
        self.threat_intel = {
            "credential_stuffing": ThreatIntel(
                source="threat_feeds_internal",
                threat_type="credential_attack",
                indicators=["multiple_failed_logins", "credential_pattern_match", "geo_anomaly"],
                severity=RiskLevel.HIGH,
                confidence=0.85,
                last_updated=datetime.now()
            ),
            "payment_fraud": ThreatIntel(
                source="threat_feeds_internal",
                threat_type="financial_fraud",
                indicators=["unusual_transaction_pattern", "velocity_check_fail", "geo_mismatch"],
                severity=RiskLevel.CRITICAL,
                confidence=0.92,
                last_updated=datetime.now()
            ),
            "data_breach_attempt": ThreatIntel(
                source="threat_feeds_internal",
                threat_type="data_exfiltration",
                indicators=["bulk_data_access", "off_hours_activity", "sensitive_file_export"],
                severity=RiskLevel.CRITICAL,
                confidence=0.88,
                last_updated=datetime.now()
            ),
            "ddos_indicator": ThreatIntel(
                source="threat_feeds_internal",
                threat_type="availability_attack",
                indicators=["traffic_spike", "connection_timeout", "service_degradation"],
                severity=RiskLevel.HIGH,
                confidence=0.78,
                last_updated=datetime.now()
            ),
            "insider_threat": ThreatIntel(
                source="threat_feeds_internal",
                threat_type="internal_malicious",
                indicators=["privilege_escalation", "unauthorized_access", "data_manipulation"],
                severity=RiskLevel.CRITICAL,
                confidence=0.75,
                last_updated=datetime.now()
            )
        }
    
    async def log_action(self, action: str, target_id: str, target_type: str, details: Dict[str, Any]):
        """记录审计日志"""
        log = AuditLog(
            event_type="sentinel_activity",
            agent_name=self.name,
            action=action,
            target_id=target_id,
            target_type=target_type,
            details=details,
            status=AuditStatus.COMPLETED
        )
        self.db.create_audit_log(log)
    
    async def assess_situation(self, scope: List[str] = None) -> SituationAssessment:
        """
        评估当前安全态势 - 核心长链推理方法
        
        推理链：
        1. 收集当前风险事件数据
        2. 分析历史风险趋势
        3. 整合威胁情报
        4. 评估关键资产状态
        5. 生成态势评估报告
        """
        logger.info(f"[{self.name}] Starting situation assessment...")
        self.state.status = "assessing"
        self.state.current_task = "situation_assessment"
        
        reasoning_chain = []
        
        # ========== 推理步骤1：数据收集 ==========
        reasoning_chain.append("Step 1: Collecting current risk event data...")
        events = self.db.get_risk_events(limit=100)
        recent_events = [e for e in events if (datetime.now() - e.created_at).total_seconds() < 86400]  # 24小时内
        
        # 按等级分类统计
        level_counts = {level: 0 for level in RiskLevel}
        for event in recent_events:
            level_counts[event.level] += 1
        
        reasoning_chain.append(f"  - Found {len(recent_events)} events in last 24 hours")
        reasoning_chain.append(f"  - Critical: {level_counts[RiskLevel.CRITICAL]}, High: {level_counts[RiskLevel.HIGH]}")
        
        # ========== 推理步骤2：趋势分析 ==========
        reasoning_chain.append("Step 2: Analyzing risk trend patterns...")
        
        # 分析过去7天的数据
        week_events = self.db.get_risk_events(limit=500)
        
        # 计算日均风险数量
        events_by_day = {}
        for event in week_events:
            day = event.created_at.strftime("%Y-%m-%d")
            events_by_day[day] = events_by_day.get(day, 0) + 1
        
        if len(events_by_day) >= 2:
            days = sorted(events_by_day.keys())
            recent_avg = sum(events_by_day.get(d, 0) for d in days[-3:]) / min(3, len(days))
            prev_avg = sum(events_by_day.get(d, 0) for d in days[:-3]) / max(1, len(days) - 3) if len(days) > 3 else recent_avg
            
            if recent_avg > prev_avg * 1.2:
                risk_trend = "increasing"
            elif recent_avg < prev_avg * 0.8:
                risk_trend = "decreasing"
            else:
                risk_trend = "stable"
        else:
            risk_trend = "stable"
        
        reasoning_chain.append(f"  - Risk trend: {risk_trend.upper()}")
        
        # ========== 推理步骤3：威胁情报整合 ==========
        reasoning_chain.append("Step 3: Integrating threat intelligence...")
        
        # 检查是否有活跃的威胁情报匹配
        active_threats = 0
        critical_assets = set()
        
        for event in recent_events:
            for intel_name, intel in self.threat_intel.items():
                # 检查事件指标是否匹配威胁情报
                if any(ind in str(event.indicators) for ind in intel.indicators):
                    active_threats += 1
                    reasoning_chain.append(f"  - Matched threat intel: {intel_name} (confidence: {intel.confidence})")
                    
                    if intel.severity in [RiskLevel.CRITICAL, RiskLevel.HIGH]:
                        critical_assets.update(event.affected_assets)
        
        # ========== 推理步骤4：关键资产评估 ==========
        reasoning_chain.append("Step 4: Evaluating critical asset exposure...")
        
        # 分析受影响的资产
        if scope:
            scoped_assets = set()
            for asset in critical_assets:
                for s in scope:
                    if s.lower() in asset.lower():
                        scoped_assets.add(asset)
            critical_assets = scoped_assets
        
        reasoning_chain.append(f"  - {len(critical_assets)} critical assets potentially at risk")
        
        # ========== 推理步骤5：综合评估与策略生成 ==========
        reasoning_chain.append("Step 5: Generating comprehensive assessment...")
        
        # 确定总体风险等级
        if level_counts[RiskLevel.CRITICAL] > 0:
            overall_level = RiskLevel.CRITICAL
            confidence = 0.95
        elif level_counts[RiskLevel.HIGH] > 3:
            overall_level = RiskLevel.HIGH
            confidence = 0.85
        elif level_counts[RiskLevel.HIGH] > 0 or level_counts[RiskLevel.MEDIUM] > 5:
            overall_level = RiskLevel.MEDIUM
            confidence = 0.75
        else:
            overall_level = RiskLevel.LOW
            confidence = 0.80
        
        # 推荐风控模式
        if overall_level == RiskLevel.CRITICAL or active_threats > 3:
            recommended_mode = ControlMode.DEEP_AUDIT
            reasoning_chain.append("  - Recommended mode: DEEP_AUDIT (critical situation detected)")
        elif overall_level in [RiskLevel.HIGH, RiskLevel.MEDIUM]:
            recommended_mode = ControlMode.PERIODIC
            reasoning_chain.append("  - Recommended mode: PERIODIC (elevated risk level)")
        else:
            recommended_mode = ControlMode.REALTIME
            reasoning_chain.append("  - Recommended mode: REALTIME (baseline monitoring)")
        
        # 更新状态
        self.state.status = "idle"
        self.state.current_task = None
        self.state.metrics["assessments_completed"] += 1
        self.state.metrics["threats_identified"] = active_threats
        
        # 记录审计日志
        await self.log_action(
            "situation_assessment",
            f"assessment_{datetime.now().strftime('%Y%m%d%H%M%S')}",
            "situation",
            {
                "overall_level": overall_level.value,
                "risk_trend": risk_trend,
                "active_threats": active_threats,
                "recommended_mode": recommended_mode.value,
                "reasoning_steps": len(reasoning_chain)
            }
        )
        
        return SituationAssessment(
            overall_risk_level=overall_level,
            risk_trend=risk_trend,
            active_threats=active_threats,
            critical_assets_at_risk=list(critical_assets),
            recommended_mode=recommended_mode,
            reasoning_chain=reasoning_chain,
            confidence_score=confidence
        )
    
    async def detect_anomalies(self, event_data: Dict[str, Any]) -> List[Dict[str, Any]]:
        """
        异常检测 - 基于模式识别和威胁情报
        
        推理链：
        1. 提取特征向量
        2. 匹配已知威胁模式
        3. 评估异常分数
        4. 生成告警
        """
        logger.info(f"[{self.name}] Detecting anomalies in event data...")
        
        anomalies = []
        reasoning_chain = []
        
        # 特征提取
        features = {
            "event_type": event_data.get("type", "unknown"),
            "source": event_data.get("source", "unknown"),
            "user_id": event_data.get("user_id"),
            "ip_address": event_data.get("ip"),
            "action": event_data.get("action"),
            "resource": event_data.get("resource"),
            "timestamp": event_data.get("timestamp")
        }
        
        reasoning_chain.append(f"Extracted features: {len(features)} dimensions")
        
        # 威胁模式匹配
        for intel_name, intel in self.threat_intel.items():
            match_score = 0
            matched_indicators = []
            
            for indicator in intel.indicators:
                # 简单的模式匹配
                for key, value in features.items():
                    if value and indicator.lower() in str(value).lower():
                        match_score += 1
                        matched_indicators.append(indicator)
            
            # 计算匹配率
            if intel.indicators:
                match_rate = len(set(matched_indicators)) / len(intel.indicators)
                
                if match_rate >= 0.3 and intel.confidence >= 0.7:
                    anomalies.append({
                        "threat_type": intel.threat_type,
                        "intel_source": intel.source,
                        "matched_indicators": list(set(matched_indicators)),
                        "match_rate": match_rate,
                        "severity": intel.severity.value,
                        "confidence": intel.confidence * match_rate,
                        "recommended_action": f"investigate_{intel.threat_type}"
                    })
                    reasoning_chain.append(
                        f"  - Threat pattern '{intel_name}': {match_rate:.2f} match rate, "
                        f"{intel.severity.value} severity"
                    )
        
        self.state.metrics["threats_identified"] += len(anomalies)
        
        return anomalies
    
    async def schedule_control_task(
        self,
        mode: ControlMode,
        scope: List[str],
        priority: TaskPriority = TaskPriority.NORMAL
    ) -> ControlTask:
        """
        调度风控任务
        
        推理链：
        1. 评估当前态势
        2. 确定任务参数
        3. 分配任务优先级
        4. 提交到任务队列
        """
        logger.info(f"[{self.name}] Scheduling control task: {mode.value}")
        
        # 创建风控任务
        task = ControlTask(
            name=f"{mode.value}_control_task",
            description=f"Execute {mode.value} control mode on scope: {', '.join(scope)}",
            mode=mode,
            scope=scope,
            status="pending",
            initiated_by=self.name
        )
        
        # 根据模式调整优先级
        if mode == ControlMode.DEEP_AUDIT:
            task_obj = ControlTask(
                id=task.id,
                name=task.name,
                description=task.description,
                mode=task.mode,
                scope=task.scope,
                status=task.status,
                created_at=task.created_at,
                initiated_by=task.initiated_by
            )
        else:
            task_obj = task
        
        # 保存到数据库
        self.db.create_control_task(task_obj)
        
        # 提交到任务队列
        await self.task_queue.submit(
            name=f"execute_control_{mode.value}",
            func=self._execute_control_task,
            task_id=task.id,
            priority=priority
        )
        
        # 更新状态
        self.state.metrics["strategies_scheduled"] += 1
        
        # 记录审计日志
        await self.log_action(
            "task_scheduled",
            task.id,
            "control_task",
            {
                "mode": mode.value,
                "scope": scope,
                "priority": priority.value
            }
        )
        
        return task_obj
    
    async def _execute_control_task(self, task_id: str):
        """执行风控任务"""
        logger.info(f"[{self.name}] Executing control task: {task_id}")
        
        self.db.update_control_task(task_id, "in_progress")
        
        # 模拟任务执行
        await asyncio.sleep(0.5)
        
        self.db.update_control_task(task_id, "completed", {
            "executed_by": self.name,
            "execution_time": datetime.now().isoformat(),
            "status": "success"
        })
    
    async def predict_risk_evolution(self, time_horizon: int = 24) -> Dict[str, Any]:
        """
        风险演变预测 - 高级长链推理
        
        推理链：
        1. 分析历史风险模式
        2. 评估当前威胁态势
        3. 考虑外部因素（威胁情报）
        4. 生成预测模型
        5. 输出风险演变趋势
        """
        logger.info(f"[{self.name}] Predicting risk evolution for next {time_horizon} hours...")
        
        reasoning_chain = []
        
        # 获取历史数据
        events = self.db.get_risk_events(limit=200)
        
        # 计算基础统计
        total_events = len(events)
        critical_count = sum(1 for e in events if e.level == RiskLevel.CRITICAL)
        
        # 时间序列分析（简化版）
        hourly_events = {}
        for event in events:
            hour = event.created_at.strftime("%Y-%m-%d %H")
            hourly_events[hour] = hourly_events.get(hour, 0) + 1
        
        # 计算趋势
        if len(hourly_events) >= 2:
            hours = sorted(hourly_events.keys())
            recent_hours = hours[-6:]
            prev_hours = hours[-12:-6] if len(hours) >= 12 else hours[:-6]
            
            recent_avg = sum(hourly_events.get(h, 0) for h in recent_hours) / len(recent_hours)
            prev_avg = sum(hourly_events.get(h, 0) for h in prev_hours) / max(1, len(prev_hours))
            
            trend_factor = recent_avg / max(1, prev_avg)
        else:
            trend_factor = 1.0
        
        reasoning_chain.append(f"Historical analysis: {total_events} events analyzed")
        reasoning_chain.append(f"Trend factor: {trend_factor:.2f}x")
        
        # 威胁情报影响评估
        active_intel_count = len([i for i in self.threat_intel.values() 
                                  if (datetime.now() - i.last_updated).total_seconds() < 3600])
        
        # 预测计算
        base_risk_rate = total_events / max(1, len(hourly_events)) if hourly_events else 1
        predicted_risk_count = int(base_risk_rate * trend_factor * (time_horizon / 24))
        
        # 风险等级预测
        if critical_count > 0 or trend_factor > 1.5:
            predicted_max_level = RiskLevel.CRITICAL
        elif trend_factor > 1.2:
            predicted_max_level = RiskLevel.HIGH
        else:
            predicted_max_level = RiskLevel.MEDIUM
        
        reasoning_chain.append(f"Prediction: {predicted_risk_count} risks in {time_horizon}h")
        reasoning_chain.append(f"Predicted max level: {predicted_max_level.value}")
        
        # 建议
        recommendations = []
        if predicted_max_level == RiskLevel.CRITICAL:
            recommendations.append("立即启动深度审计模式")
            recommendations.append("通知安全响应团队")
        if trend_factor > 1.3:
            recommendations.append("增强监控频率")
        
        return {
            "time_horizon_hours": time_horizon,
            "predicted_risk_count": predicted_risk_count,
            "predicted_max_level": predicted_max_level.value,
            "trend_factor": trend_factor,
            "active_threat_intel": active_intel_count,
            "reasoning_chain": reasoning_chain,
            "recommendations": recommendations
        }
    
    async def sync_threat_intel(self, intel_data: List[Dict[str, Any]]) -> int:
        """
        同步威胁情报
        
        推理链：
        1. 验证情报来源
        2. 评估情报质量
        3. 融合情报数据
        4. 更新情报库
        """
        logger.info(f"[{self.name}] Syncing threat intelligence...")
        
        updated_count = 0
        
        for intel in intel_data:
            intel_name = intel.get("name", "unknown")
            
            # 验证必需字段
            required_fields = ["threat_type", "indicators", "severity"]
            if not all(field in intel for field in required_fields):
                logger.warning(f"Invalid threat intel: {intel_name}")
                continue
            
            # 评估情报质量
            quality_score = 0
            if "source" in intel:
                quality_score += 0.3
            if "confidence" in intel:
                quality_score += intel["confidence"] * 0.5
            if "indicators" in intel and len(intel["indicators"]) > 3:
                quality_score += 0.2
            
            if quality_score >= 0.5:
                self.threat_intel[intel_name] = ThreatIntel(
                    source=intel.get("source", "external"),
                    threat_type=intel["threat_type"],
                    indicators=intel["indicators"],
                    severity=RiskLevel(intel["severity"]),
                    confidence=quality_score,
                    last_updated=datetime.now()
                )
                updated_count += 1
        
        return updated_count
    
    def get_state(self) -> AgentState:
        """获取Agent状态"""
        self.state.last_active = datetime.now()
        return self.state
    
    def get_capabilities(self) -> List[str]:
        """获取Agent能力列表"""
        return self.state.capabilities
