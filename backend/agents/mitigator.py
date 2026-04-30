"""
Smart Risk Guardian - 智能风控卫士
Mitigator Agent（处置）- 风险处置方案生成、自动执行响应
"""
import asyncio
import logging
from datetime import datetime
from typing import List, Dict, Any, Optional
from dataclasses import dataclass

from models import (
    RiskEvent, RiskAssessment, MitigationAction, RiskLevel,
    AuditLog, AuditStatus
)
from database import Database
from task_queue import TaskQueue, TaskPriority

logger = logging.getLogger(__name__)


@dataclass
class MitigationPlan:
    """处置计划"""
    plan_id: str
    actions: List[MitigationAction]
    estimated_duration: int  # 分钟
    success_probability: float
    risks_of_failure: List[str]
    rollback_plan: List[str]


class MitigatorAgent:
    """
    Mitigator Agent（处置Agent）
    
    核心能力：
    1. 处置方案智能生成
    2. 自动响应执行
    3. 风险收益分析
    4. 回滚机制
    5. 进度追踪
    """
    
    def __init__(self, db: Database, task_queue: TaskQueue):
        self.name = "Mitigator Agent"
        self.db = db
        self.task_queue = task_queue
        
        # 处置模板库
        self.mitigation_templates = self._init_mitigation_templates()
        
    def _init_mitigation_templates(self) -> Dict[str, Dict[str, Any]]:
        """初始化处置模板库"""
        return {
            "account_lock": {
                "action_type": "account_lock",
                "description": "锁定可疑账户",
                "priority": 1,
                "execution_steps": [
                    "验证账户身份",
                    "临时锁定账户",
                    "记录锁定原因",
                    "通知账户所有者"
                ],
                "estimated_time": 5,
                "rollback_steps": ["解除账户锁定", "验证用户身份"],
                "applicable_levels": ["critical", "high"]
            },
            "transaction_hold": {
                "action_type": "transaction_hold",
                "description": "暂停可疑交易",
                "priority": 1,
                "execution_steps": [
                    "识别交易ID",
                    "更新交易状态为待审核",
                    "通知风控团队",
                    "等待人工确认"
                ],
                "estimated_time": 10,
                "rollback_steps": ["恢复交易状态", "通知客户"],
                "applicable_levels": ["critical", "high"]
            },
            "ip_block": {
                "action_type": "ip_block",
                "description": "封禁可疑IP地址",
                "priority": 2,
                "execution_steps": [
                    "记录IP地址",
                    "添加到防火墙黑名单",
                    "更新WAF规则",
                    "记录日志"
                ],
                "estimated_time": 3,
                "rollback_steps": ["从黑名单移除", "验证IP地址清白"],
                "applicable_levels": ["high", "medium"]
            },
            "access_revocation": {
                "action_type": "access_revocation",
                "description": "撤销敏感资源访问权限",
                "priority": 1,
                "execution_steps": [
                    "识别用户和资源",
                    "撤销访问令牌",
                    "更新权限配置",
                    "通知用户"
                ],
                "estimated_time": 8,
                "rollback_steps": ["恢复访问权限", "人工审批"],
                "applicable_levels": ["critical", "high"]
            },
            "alert_escalation": {
                "action_type": "alert_escalation",
                "description": "告警升级通知",
                "priority": 2,
                "execution_steps": [
                    "生成告警摘要",
                    "确定升级级别",
                    "发送通知",
                    "记录升级"
                ],
                "estimated_time": 2,
                "rollback_steps": ["撤销通知"],
                "applicable_levels": ["critical", "high", "medium"]
            },
            "session_termination": {
                "action_type": "session_termination",
                "description": "终止可疑会话",
                "priority": 2,
                "execution_steps": [
                    "识别会话ID",
                    "强制终止会话",
                    "清除会话数据",
                    "记录终止原因"
                ],
                "estimated_time": 2,
                "rollback_steps": ["允许重新登录"],
                "applicable_levels": ["high", "medium"]
            },
            "data_isolation": {
                "action_type": "data_isolation",
                "description": "隔离疑似泄露数据",
                "priority": 1,
                "execution_steps": [
                    "识别敏感数据位置",
                    "移动数据到隔离区",
                    "限制访问权限",
                    "通知数据保护团队"
                ],
                "estimated_time": 15,
                "rollback_steps": ["恢复数据位置", "验证数据完整性"],
                "applicable_levels": ["critical"]
            },
            "security_patch": {
                "action_type": "security_patch",
                "description": "应用安全补丁",
                "priority": 3,
                "execution_steps": [
                    "识别需要修补的系统",
                    "下载安全补丁",
                    "测试补丁兼容性",
                    "应用补丁",
                    "验证修补效果"
                ],
                "estimated_time": 60,
                "rollback_steps": ["回滚补丁", "恢复系统"],
                "applicable_levels": ["medium", "low"]
            },
            "rule_update": {
                "action_type": "rule_update",
                "description": "更新风控规则",
                "priority": 3,
                "execution_steps": [
                    "分析现有规则",
                    "设计新规则",
                    "测试规则效果",
                    "部署新规则"
                ],
                "estimated_time": 30,
                "rollback_steps": ["回滚到旧规则"],
                "applicable_levels": ["medium", "low"]
            },
            "monitoring_enhance": {
                "action_type": "monitoring_enhance",
                "description": "增强监控",
                "priority": 4,
                "execution_steps": [
                    "识别监控盲点",
                    "添加监控指标",
                    "调整告警阈值",
                    "验证监控有效性"
                ],
                "estimated_time": 20,
                "rollback_steps": ["恢复原监控配置"],
                "applicable_levels": ["low"]
            }
        }
    
    async def log_action(self, action: str, target_id: str, target_type: str, details: Dict[str, Any]):
        """记录审计日志"""
        log = AuditLog(
            event_type="mitigator_activity",
            agent_name=self.name,
            action=action,
            target_id=target_id,
            target_type=target_type,
            details=details,
            status=AuditStatus.COMPLETED
        )
        self.db.create_audit_log(log)
    
    async def create_mitigation_plan(
        self,
        risk_event: RiskEvent,
        assessment: RiskAssessment
    ) -> MitigationPlan:
        """
        创建处置计划 - 核心长链推理方法
        
        推理链：
        1. 分析风险特征
        2. 选择处置模板
        3. 评估行动风险
        4. 生成执行计划
        5. 设计回滚方案
        """
        logger.info(f"[{self.name}] Creating mitigation plan for risk: {risk_event.title}")
        
        reasoning_chain = []
        
        # ========== 推理步骤1：风险特征分析 ==========
        reasoning_chain.append("Step 1: Analyzing risk characteristics...")
        
        risk_profile = {
            "level": risk_event.level,
            "category": risk_event.category,
            "affected_assets": risk_event.affected_assets,
            "score": assessment.score,
            "impact_areas": assessment.affected_business_areas
        }
        
        reasoning_chain.append(f"  - Risk level: {risk_profile['level'].value}")
        reasoning_chain.append(f"  - Risk category: {risk_profile['category'].value}")
        reasoning_chain.append(f"  - Risk score: {assessment.score:.2f}")
        
        # ========== 推理步骤2：选择处置模板 ==========
        reasoning_chain.append("Step 2: Selecting mitigation templates...")
        
        selected_templates = []
        risk_level = risk_event.level if isinstance(risk_event.level, str) else risk_event.level.value
        applicable_levels = risk_level.split(',')
        
        for template_name, template in self.mitigation_templates.items():
            if risk_level in template["applicable_levels"]:
                selected_templates.append((template_name, template))
        
        reasoning_chain.append(f"  - Found {len(selected_templates)} applicable templates")
        
        # ========== 推理步骤3：行动序列规划 ==========
        reasoning_chain.append("Step 3: Planning action sequence...")
        
        # 按优先级排序
        selected_templates.sort(key=lambda x: x[1]["priority"])
        
        actions = []
        total_time = 0
        
        for template_name, template in selected_templates[:5]:  # 最多5个动作
            action = MitigationAction(
                risk_event_id=risk_event.id,
                assessment_id=assessment.id,
                action_type=template["action_type"],
                description=template["description"],
                priority=template["priority"],
                assigned_to=self.name
            )
            actions.append(action)
            total_time += template["estimated_time"]
            
            reasoning_chain.append(f"  - Action {len(actions)}: {template['action_type']} "
                                  f"(est. {template['estimated_time']}min)")
        
        # ========== 推理步骤4：风险收益分析 ==========
        reasoning_chain.append("Step 4: Performing risk-benefit analysis...")
        
        # 计算成功率
        success_probability = self._calculate_success_probability(
            actions, risk_event, assessment
        )
        reasoning_chain.append(f"  - Estimated success probability: {success_probability:.2%}")
        
        # 识别失败风险
        failure_risks = self._identify_failure_risks(actions, risk_event)
        reasoning_chain.append(f"  - Identified {len(failure_risks)} potential failure risks")
        
        # ========== 推理步骤5：回滚方案设计 ==========
        reasoning_chain.append("Step 5: Designing rollback plan...")
        
        rollback_steps = []
        for template_name, template in selected_templates[:3]:
            rollback_steps.extend(template["rollback_steps"])
        
        reasoning_chain.append(f"  - Generated {len(rollback_steps)} rollback steps")
        
        # 创建处置计划
        plan = MitigationPlan(
            plan_id=f"plan_{datetime.now().strftime('%Y%m%d%H%M%S%f')}",
            actions=actions,
            estimated_duration=total_time,
            success_probability=success_probability,
            risks_of_failure=failure_risks,
            rollback_plan=rollback_steps
        )
        
        # 保存动作到数据库
        for action in actions:
            self.db.create_mitigation_action(action)
        
        # 记录审计日志
        await self.log_action(
            "mitigation_plan_created",
            plan.plan_id,
            "mitigation_plan",
            {
                "risk_event_id": risk_event.id,
                "actions_count": len(actions),
                "estimated_duration": total_time,
                "success_probability": success_probability,
                "reasoning_steps": len(reasoning_chain)
            }
        )
        
        return plan
    
    def _calculate_success_probability(
        self,
        actions: List[MitigationAction],
        event: RiskEvent,
        assessment: RiskAssessment
    ) -> float:
        """计算处置成功率"""
        
        # 基础成功率
        base_prob = 0.9
        
        # 根据风险等级调整
        if event.level == RiskLevel.CRITICAL:
            base_prob *= 0.8
        elif event.level == RiskLevel.HIGH:
            base_prob *= 0.9
        else:
            base_prob *= 0.95
        
        # 根据行动数量调整（越多越复杂）
        action_factor = 1.0 - (len(actions) - 1) * 0.05
        
        # 根据评估分数调整
        score_factor = 1.0 - (assessment.score / 100) * 0.1
        
        return max(0.5, min(1.0, base_prob * action_factor * score_factor))
    
    def _identify_failure_risks(
        self,
        actions: List[MitigationAction],
        event: RiskEvent
    ) -> List[str]:
        """识别处置失败风险"""
        risks = []
        
        for action in actions:
            if action.action_type == "account_lock":
                risks.append("可能影响正常用户")
            if action.action_type == "transaction_hold":
                risks.append("可能延误业务处理")
            if action.action_type == "ip_block":
                risks.append("可能误封合法IP")
            if action.action_type == "access_revocation":
                risks.append("可能影响业务功能")
            if action.action_type == "data_isolation":
                risks.append("可能影响数据可用性")
        
        return list(set(risks))
    
    async def execute_mitigation_plan(
        self,
        plan: MitigationPlan,
        risk_event: RiskEvent
    ) -> Dict[str, Any]:
        """
        执行处置计划
        
        推理链：
        1. 验证计划完整性
        2. 按顺序执行动作
        3. 监控执行状态
        4. 处理异常情况
        5. 更新处置状态
        """
        logger.info(f"[{self.name}] Executing mitigation plan: {plan.plan_id}")
        
        execution_results = {
            "plan_id": plan.plan_id,
            "risk_event_id": risk_event.id,
            "actions_executed": 0,
            "actions_succeeded": 0,
            "actions_failed": 0,
            "total_time": 0,
            "action_results": []
        }
        
        start_time = datetime.now()
        
        for action in plan.actions:
            logger.info(f"[{self.name}] Executing action: {action.action_type}")
            
            # 更新动作状态
            self.db.update_mitigation_status(action.id, "in_progress")
            
            # 执行动作
            try:
                result = await self._execute_action(action, risk_event)
                
                # 更新状态
                self.db.update_mitigation_status(
                    action.id,
                    "completed" if result["success"] else "failed",
                    result
                )
                
                execution_results["actions_executed"] += 1
                if result["success"]:
                    execution_results["actions_succeeded"] += 1
                else:
                    execution_results["actions_failed"] += 1
                
                execution_results["action_results"].append(result)
                
                # 模拟执行时间
                await asyncio.sleep(0.3)
                
            except Exception as e:
                logger.error(f"Action execution failed: {e}")
                execution_results["actions_failed"] += 1
                execution_results["action_results"].append({
                    "action_id": action.id,
                    "action_type": action.action_type,
                    "success": False,
                    "error": str(e)
                })
        
        end_time = datetime.now()
        execution_results["total_time"] = (end_time - start_time).total_seconds()
        
        # 更新风险事件状态
        if execution_results["actions_succeeded"] > 0:
            self.db.update_risk_event_status(risk_event.id, "mitigating")
        
        # 记录审计日志
        await self.log_action(
            "mitigation_plan_executed",
            plan.plan_id,
            "mitigation_plan",
            {
                "actions_executed": execution_results["actions_executed"],
                "actions_succeeded": execution_results["actions_succeeded"],
                "actions_failed": execution_results["actions_failed"],
                "total_time": execution_results["total_time"]
            }
        )
        
        return execution_results
    
    async def _execute_action(
        self,
        action: MitigationAction,
        event: RiskEvent
    ) -> Dict[str, Any]:
        """执行单个处置动作"""
        
        template = self.mitigation_templates.get(action.action_type, {})
        execution_steps = template.get("execution_steps", [])
        
        step_results = []
        for step in execution_steps:
            # 模拟步骤执行
            await asyncio.sleep(0.1)
            step_results.append({
                "step": step,
                "status": "completed",
                "timestamp": datetime.now().isoformat()
            })
        
        return {
            "action_id": action.id,
            "action_type": action.action_type,
            "success": True,
            "steps_executed": len(step_results),
            "step_results": step_results,
            "executed_at": datetime.now().isoformat()
        }
    
    async def auto_respond(
        self,
        risk_event: RiskEvent,
        assessment: RiskAssessment
    ) -> Dict[str, Any]:
        """
        自动响应 - 一键处置
        
        推理链：
        1. 评估是否需要自动响应
        2. 创建处置计划
        3. 执行处置
        4. 验证效果
        """
        logger.info(f"[{self.name}] Starting auto-response for risk: {risk_event.id}")
        
        # 仅对高风险事件自动响应
        if risk_event.level not in [RiskLevel.CRITICAL, RiskLevel.HIGH]:
            return {
                "status": "skipped",
                "reason": "Risk level too low for auto-response"
            }
        
        # 创建处置计划
        plan = await self.create_mitigation_plan(risk_event, assessment)
        
        # 执行处置
        result = await self.execute_mitigation_plan(plan, risk_event)
        
        # 验证效果
        verification = await self._verify_mitigation_effect(risk_event)
        
        return {
            "plan_id": plan.plan_id,
            "execution_result": result,
            "verification": verification,
            "status": "completed" if verification["effectiveness"] > 0.7 else "needs_review"
        }
    
    async def _verify_mitigation_effect(self, event: RiskEvent) -> Dict[str, Any]:
        """验证处置效果"""
        
        # 获取最新的处置动作
        mitigations = self.db.get_pending_mitigations()
        event_mitigations = [m for m in mitigations if m.risk_event_id == event.id]
        
        if not event_mitigations:
            return {
                "effectiveness": 0.0,
                "indicators": [],
                "needs_review": True
            }
        
        # 计算效果指标
        completed = sum(1 for m in event_mitigations if m.status == "completed")
        total = len(event_mitigations)
        
        effectiveness = completed / total if total > 0 else 0
        
        return {
            "effectiveness": effectiveness,
            "completed_actions": completed,
            "total_actions": total,
            "needs_review": effectiveness < 1.0
        }
    
    async def rollback_action(
        self,
        action_id: str
    ) -> Dict[str, Any]:
        """回滚处置动作"""
        logger.info(f"[{self.name}] Rolling back action: {action_id}")
        
        # 获取动作信息
        mitigations = self.db.get_pending_mitigations()
        action = next((m for m in mitigations if m.id == action_id), None)
        
        if not action:
            return {
                "success": False,
                "error": "Action not found"
            }
        
        # 获取回滚步骤
        template = self.mitigation_templates.get(action.action_type, {})
        rollback_steps = template.get("rollback_steps", [])
        
        # 执行回滚
        rollback_results = []
        for step in rollback_steps:
            await asyncio.sleep(0.2)
            rollback_results.append({
                "step": step,
                "status": "completed"
            })
        
        await self.log_action(
            "action_rollback",
            action_id,
            "mitigation_action",
            {"rollback_steps": len(rollback_steps)}
        )
        
        return {
            "success": True,
            "action_id": action_id,
            "rollback_steps": rollback_results
        }
    
    async def get_pending_actions(self) -> List[MitigationAction]:
        """获取待处理的动作"""
        return self.db.get_pending_mitigations()
    
    async def monitor_mitigation_progress(
        self,
        plan_id: str
    ) -> Dict[str, Any]:
        """监控处置进度"""
        
        # 获取计划相关的所有动作
        mitigations = self.db.get_pending_mitigations()
        
        status_counts = {
            "pending": 0,
            "in_progress": 0,
            "completed": 0,
            "failed": 0
        }
        
        for m in mitigations:
            status_counts[m.status] = status_counts.get(m.status, 0) + 1
        
        total = sum(status_counts.values())
        progress = (status_counts["completed"] / total * 100) if total > 0 else 0
        
        return {
            "plan_id": plan_id,
            "total_actions": total,
            "completed": status_counts["completed"],
            "in_progress": status_counts["in_progress"],
            "pending": status_counts["pending"],
            "failed": status_counts["failed"],
            "progress_percent": progress
        }
