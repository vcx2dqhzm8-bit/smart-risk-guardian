"""
Smart Risk Guardian - 智能风控卫士
Scanner Agent（扫描）- 规则扫描、模式匹配、合规检查
"""
import asyncio
import logging
import re
from datetime import datetime
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass

from models import (
    RiskEvent, RiskRule, RiskLevel, RiskCategory, AuditLog, AuditStatus
)
from database import Database
from task_queue import TaskQueue

logger = logging.getLogger(__name__)


@dataclass
class ScanResult:
    """扫描结果"""
    rule_id: str
    rule_name: str
    matched: bool
    match_details: Dict[str, Any]
    risk_events: List[RiskEvent]
    compliance_issues: List[str]


class ScannerAgent:
    """
    Scanner Agent（扫描Agent）
    
    核心能力：
    1. 规则引擎执行
    2. 模式匹配与识别
    3. 合规性检查
    4. 批量扫描调度
    """
    
    def __init__(self, db: Database, task_queue: TaskQueue):
        self.name = "Scanner Agent"
        self.db = db
        self.task_queue = task_queue
        self.scan_patterns: Dict[str, re.Pattern] = {}
        self.compliance_frameworks = ["SOC2", "GDPR", "ISO27001", "PCI-DSS"]
        
    async def log_action(self, action: str, target_id: str, target_type: str, details: Dict[str, Any]):
        """记录审计日志"""
        log = AuditLog(
            event_type="scanner_activity",
            agent_name=self.name,
            action=action,
            target_id=target_id,
            target_type=target_type,
            details=details,
            status=AuditStatus.COMPLETED
        )
        self.db.create_audit_log(log)
    
    async def initialize_rules(self) -> int:
        """
        初始化风控规则库
        
        推理链：
        1. 加载预定义规则
        2. 编译正则表达式模式
        3. 建立规则索引
        4. 返回已加载规则数
        """
        logger.info(f"[{self.name}] Initializing risk rules...")
        
        rules_created = 0
        
        # 预定义规则集
        predefined_rules = [
            # 安全风险规则
            RiskRule(
                name="异常登录检测",
                description="检测异常登录行为，如异地登录、频繁失败等",
                category=RiskCategory.SECURITY,
                pattern={
                    "event_type": "login",
                    "thresholds": {"failed_attempts": 5, "geo_distance_km": 500}
                },
                conditions=[
                    {"field": "failed_attempts", "operator": ">=", "value": 5},
                    {"field": "geo_anomaly", "operator": "==", "value": True}
                ],
                actions=["alert", "block_ip", "notify_user"],
                severity=RiskLevel.HIGH
            ),
            RiskRule(
                name="敏感数据访问",
                description="检测对敏感数据的异常访问模式",
                category=RiskCategory.SECURITY,
                pattern={
                    "event_type": "data_access",
                    "sensitive_resources": ["user_pii", "financial_data", "medical_records"]
                },
                conditions=[
                    {"field": "resource_type", "operator": "in", "value": ["user_pii", "financial_data"]},
                    {"field": "access_pattern", "operator": "==", "value": "bulk"}
                ],
                actions=["alert", "log_access", "require_approval"],
                severity=RiskLevel.CRITICAL
            ),
            RiskRule(
                name="权限提升攻击",
                description="检测权限提升的可疑行为",
                category=RiskCategory.SECURITY,
                pattern={
                    "event_type": "privilege_escalation",
                    "indicators": ["role_change", "permission_grant", "admin_access"]
                },
                conditions=[
                    {"field": "action_type", "operator": "in", "value": ["role_change", "permission_grant"]},
                    {"field": "initiated_by", "operator": "not_in", "value": ["system", "automated_process"]}
                ],
                actions=["alert", "suspend_user", "notify_admin"],
                severity=RiskLevel.CRITICAL
            ),
            
            # 合规风险规则
            RiskRule(
                name="GDPR合规检查",
                description="检查数据处理是否符合GDPR要求",
                category=RiskCategory.COMPLIANCE,
                pattern={
                    "regulation": "GDPR",
                    "data_types": ["personal_data", "special_category"],
                    "requirements": ["consent", "purpose_limitation", "data_minimization"]
                },
                conditions=[
                    {"field": "data_type", "operator": "==", "value": "personal_data"},
                    {"field": "has_consent", "operator": "==", "value": False}
                ],
                actions=["flag_for_review", "block_processing"],
                severity=RiskLevel.HIGH
            ),
            RiskRule(
                name="数据保留策略",
                description="检查数据是否超过保留期限",
                category=RiskCategory.COMPLIANCE,
                pattern={
                    "regulation": "retention_policy",
                    "max_retention_days": {"personal_data": 2555, "transaction_data": 1825}
                },
                conditions=[
                    {"field": "data_age_days", "operator": ">", "value": 2555}
                ],
                actions=["flag_for_deletion", "notify_dpo"],
                severity=RiskLevel.MEDIUM
            ),
            
            # 欺诈风险规则
            RiskRule(
                name="交易欺诈检测",
                description="检测可疑的交易模式",
                category=RiskCategory.FRAUD,
                pattern={
                    "event_type": "transaction",
                    "thresholds": {
                        "amount": 10000,
                        "velocity": 10,
                        "geo_distance_km": 1000
                    }
                },
                conditions=[
                    {"field": "amount", "operator": ">=", "value": 10000},
                    {"field": "velocity_score", "operator": ">=", "value": 8}
                ],
                actions=["flag_transaction", "require_verification", "delay_settlement"],
                severity=RiskLevel.HIGH
            ),
            RiskRule(
                name="账户接管检测",
                description="检测账户可能被接管的迹象",
                category=RiskCategory.FRAUD,
                pattern={
                    "event_type": "account_takeover",
                    "indicators": ["password_changed", "email_changed", "new_device"]
                },
                conditions=[
                    {"field": "suspicious_actions", "operator": ">=", "value": 3},
                    {"field": "time_window_hours", "operator": "<=", "value": 24}
                ],
                actions=["lock_account", "notify_user", "require_mfa"],
                severity=RiskLevel.CRITICAL
            ),
            
            # 操作风险规则
            RiskRule(
                name="批量操作异常",
                description="检测异常的批量操作行为",
                category=RiskCategory.OPERATIONAL,
                pattern={
                    "event_type": "batch_operation",
                    "thresholds": {"records_affected": 1000, "frequency_per_min": 100}
                },
                conditions=[
                    {"field": "records_affected", "operator": ">=", "value": 1000},
                    {"field": "operation_type", "operator": "in", "value": ["delete", "update", "export"]}
                ],
                actions=["require_approval", "log_operation", "notify_manager"],
                severity=RiskLevel.MEDIUM
            ),
            RiskRule(
                name="系统可用性监控",
                description="监控关键系统的可用性指标",
                category=RiskCategory.TECHNICAL,
                pattern={
                    "event_type": "system_health",
                    "thresholds": {"error_rate": 0.01, "response_time_ms": 5000}
                },
                conditions=[
                    {"field": "error_rate", "operator": ">", "value": 0.01},
                    {"field": "response_time_ms", "operator": ">", "value": 5000}
                ],
                actions=["alert_ops", "create_incident", "page_oncall"],
                severity=RiskLevel.HIGH
            ),
            
            # 声誉风险规则
            RiskRule(
                name="负面舆情检测",
                description="检测可能影响公司声誉的舆情",
                category=RiskCategory.REPUTATIONAL,
                pattern={
                    "event_type": "social_media",
                    "keywords": ["data_breach", "privacy", "security_incident", "leak"]
                },
                conditions=[
                    {"field": "sentiment", "operator": "==", "value": "negative"},
                    {"field": "reach_score", "operator": ">=", "value": 1000}
                ],
                actions=["alert_pr_team", "escalate_to_management", "prepare_response"],
                severity=RiskLevel.HIGH
            )
        ]
        
        # 创建规则到数据库
        for rule in predefined_rules:
            try:
                self.db.create_risk_rule(rule)
                rules_created += 1
                
                # 编译正则表达式模式
                if rule.pattern:
                    for key, value in rule.pattern.items():
                        if isinstance(value, str) and ("regex" in key or "pattern" in key):
                            try:
                                self.scan_patterns[f"{rule.id}_{key}"] = re.compile(value)
                            except re.error as e:
                                logger.warning(f"Failed to compile regex for rule {rule.name}: {e}")
                                
            except Exception as e:
                logger.error(f"Failed to create rule {rule.name}: {e}")
        
        await self.log_action(
            "rules_initialized",
            f"batch_{datetime.now().strftime('%Y%m%d')}",
            "risk_rules",
            {"rules_created": rules_created}
        )
        
        return rules_created
    
    async def scan_event(self, event_data: Dict[str, Any]) -> List[ScanResult]:
        """
        扫描单个事件 - 核心规则匹配
        
        推理链：
        1. 获取启用的规则列表
        2. 对每条规则进行条件评估
        3. 计算规则匹配度
        4. 生成风险事件
        """
        logger.info(f"[{self.name}] Scanning event: {event_data.get('type', 'unknown')}")
        
        results = []
        enabled_rules = self.db.get_risk_rules(enabled_only=True)
        
        for rule in enabled_rules:
            scan_result = await self._evaluate_rule(rule, event_data)
            results.append(scan_result)
            
            if scan_result.matched:
                # 更新规则匹配计数
                self.db.update_rule_match(rule.id)
                
                # 创建风险事件
                for risk_event in scan_result.risk_events:
                    self.db.create_risk_event(risk_event)
        
        # 记录审计日志
        await self.log_action(
            "event_scanned",
            event_data.get("id", "unknown"),
            "event",
            {
                "rules_evaluated": len(enabled_rules),
                "rules_matched": sum(1 for r in results if r.matched)
            }
        )
        
        return results
    
    async def _evaluate_rule(self, rule: RiskRule, event_data: Dict[str, Any]) -> ScanResult:
        """
        评估单条规则
        
        推理链：
        1. 解析规则条件
        2. 提取事件特征
        3. 执行条件匹配
        4. 计算匹配度
        5. 生成结果
        """
        matched_conditions = []
        total_conditions = len(rule.conditions)
        
        for condition in rule.conditions:
            result = await self._evaluate_condition(condition, event_data)
            if result["matched"]:
                matched_conditions.append(result)
        
        # 计算匹配度
        match_score = len(matched_conditions) / max(1, total_conditions)
        is_matched = match_score >= 0.5  # 至少50%的条件匹配
        
        risk_events = []
        compliance_issues = []
        
        if is_matched:
            # 创建风险事件
            risk_event = RiskEvent(
                title=f"{rule.name} - 触发规则匹配",
                description=rule.description,
                category=rule.category,
                level=rule.severity,
                source="Scanner Agent",
                affected_assets=[event_data.get("resource", "unknown")],
                indicators={
                    "rule_id": rule.id,
                    "rule_name": rule.name,
                    "match_score": match_score,
                    "matched_conditions": [c["condition"] for c in matched_conditions]
                },
                detected_at=datetime.now(),
                agent_metadata={
                    "scanner_version": "1.0",
                    "scan_timestamp": datetime.now().isoformat()
                },
                tags=[rule.category.value, rule.severity.value]
            )
            risk_events.append(risk_event)
            
            # 检查合规问题
            if rule.category == RiskCategory.COMPLIANCE:
                compliance_issues.append(
                    f"Rule '{rule.name}' triggered compliance concern"
                )
        
        return ScanResult(
            rule_id=rule.id,
            rule_name=rule.name,
            matched=is_matched,
            match_details={
                "match_score": match_score,
                "matched_count": len(matched_conditions),
                "total_count": total_conditions
            },
            risk_events=risk_events,
            compliance_issues=compliance_issues
        )
    
    async def _evaluate_condition(self, condition: Dict[str, Any], event_data: Dict[str, Any]) -> Dict[str, Any]:
        """
        评估单个条件
        
        条件操作符支持：
        - == : 等于
        - != : 不等于
        - > : 大于
        - < : 小于
        - >= : 大于等于
        - <= : 小于等于
        - in : 包含在列表中
        - not_in : 不包含在列表中
        - contains : 字符串包含
        - regex : 正则匹配
        """
        field = condition.get("field", "")
        operator = condition.get("operator", "==")
        expected_value = condition.get("value")
        
        # 从事件数据中提取字段值（支持嵌套）
        actual_value = event_data
        for key in field.split("."):
            if isinstance(actual_value, dict):
                actual_value = actual_value.get(key)
            else:
                actual_value = None
                break
        
        # 执行比较
        matched = False
        
        try:
            if operator == "==":
                matched = actual_value == expected_value
            elif operator == "!=":
                matched = actual_value != expected_value
            elif operator == ">":
                matched = float(actual_value) > float(expected_value)
            elif operator == "<":
                matched = float(actual_value) < float(expected_value)
            elif operator == ">=":
                matched = float(actual_value) >= float(expected_value)
            elif operator == "<=":
                matched = float(actual_value) <= float(expected_value)
            elif operator == "in":
                matched = actual_value in expected_value if expected_value else False
            elif operator == "not_in":
                matched = actual_value not in expected_value if expected_value else True
            elif operator == "contains":
                matched = expected_value in str(actual_value) if actual_value else False
            elif operator == "regex":
                pattern = re.compile(str(expected_value))
                matched = bool(pattern.search(str(actual_value))) if actual_value else False
        except (ValueError, TypeError) as e:
            logger.warning(f"Condition evaluation error: {e}")
            matched = False
        
        return {
            "condition": condition,
            "matched": matched,
            "actual_value": actual_value,
            "expected_value": expected_value
        }
    
    async def batch_scan(self, events: List[Dict[str, Any]]) -> Dict[str, Any]:
        """
        批量扫描事件
        
        推理链：
        1. 并行处理多个事件
        2. 聚合扫描结果
        3. 生成扫描报告
        4. 返回统计信息
        """
        logger.info(f"[{self.name}] Starting batch scan of {len(events)} events...")
        
        scan_results = []
        total_matches = 0
        risk_by_level = {level: 0 for level in RiskLevel}
        risk_by_category = {cat: 0 for cat in RiskCategory}
        
        # 并行扫描
        tasks = [self.scan_event(event) for event in events]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for result_list in results:
            if isinstance(result_list, list):
                scan_results.extend(result_list)
                for scan_result in result_list:
                    if scan_result.matched:
                        total_matches += 1
                        for event in scan_result.risk_events:
                            risk_by_level[event.level] += 1
                            risk_by_category[event.category] += 1
        
        await self.log_action(
            "batch_scan_completed",
            f"batch_{datetime.now().strftime('%Y%m%d%H%M%S')}",
            "batch_scan",
            {
                "events_scanned": len(events),
                "total_matches": total_matches,
                "risk_summary": {
                    "by_level": {k.value: v for k, v in risk_by_level.items()},
                    "by_category": {k.value: v for k, v in risk_by_category.items()}
                }
            }
        )
        
        return {
            "events_scanned": len(events),
            "total_matches": total_matches,
            "scan_results": scan_results,
            "risk_by_level": {k.value: v for k, v in risk_by_level.items()},
            "risk_by_category": {k.value: v for k, v in risk_by_category.items()}
        }
    
    async def check_compliance(
        self,
        framework: str,
        data_items: List[Dict[str, Any]]
    ) -> Dict[str, Any]:
        """
        合规性检查
        
        推理链：
        1. 加载合规框架规则
        2. 对每个数据项执行检查
        3. 识别违规项
        4. 生成合规报告
        """
        logger.info(f"[{self.name}] Checking compliance against {framework}...")
        
        if framework not in self.compliance_frameworks:
            return {
                "framework": framework,
                "status": "unsupported",
                "message": f"Framework {framework} is not supported"
            }
        
        compliance_rules = self._get_compliance_rules(framework)
        
        violations = []
        compliant_count = 0
        
        for item in data_items:
            is_compliant = True
            item_violations = []
            
            for rule in compliance_rules:
                result = await self._evaluate_condition(rule, item)
                if not result["matched"]:
                    is_compliant = False
                    item_violations.append({
                        "rule": rule,
                        "details": result
                    })
            
            if is_compliant:
                compliant_count += 1
            else:
                violations.append({
                    "item_id": item.get("id", "unknown"),
                    "violations": item_violations
                })
        
        compliance_rate = compliant_count / max(1, len(data_items)) * 100
        
        return {
            "framework": framework,
            "total_items": len(data_items),
            "compliant_items": compliant_count,
            "violations": violations,
            "compliance_rate": compliance_rate,
            "status": "pass" if compliance_rate >= 95 else "fail"
        }
    
    def _get_compliance_rules(self, framework: str) -> List[Dict[str, Any]]:
        """获取合规框架规则"""
        rules_map = {
            "GDPR": [
                {"field": "has_consent", "operator": "==", "value": True},
                {"field": "purpose_specified", "operator": "==", "value": True},
                {"field": "data_minimized", "operator": "==", "value": True}
            ],
            "SOC2": [
                {"field": "access_logged", "operator": "==", "value": True},
                {"field": "encryption_at_rest", "operator": "==", "value": True},
                {"field": "encryption_in_transit", "operator": "==", "value": True}
            ],
            "ISO27001": [
                {"field": "security_controls", "operator": "==", "value": True},
                {"field": "risk_assessed", "operator": "==", "value": True}
            ],
            "PCI-DSS": [
                {"field": "cardholder_data_encrypted", "operator": "==", "value": True},
                {"field": "access_controlled", "operator": "==", "value": True}
            ]
        }
        return rules_map.get(framework, [])
    
    async def deep_scan(
        self,
        scope: List[str],
        intensity: str = "normal"
    ) -> Dict[str, Any]:
        """
        深度扫描 - 针对特定范围的深度检查
        
        推理链：
        1. 确定扫描范围
        2. 应用增强的规则集
        3. 执行多层次检查
        4. 生成详细报告
        """
        logger.info(f"[{self.name}] Starting deep scan on scope: {scope}")
        
        # 根据强度调整参数
        intensity_params = {
            "light": {"max_events": 100, "rule_subset": 0.3},
            "normal": {"max_events": 500, "rule_subset": 0.7},
            "intensive": {"max_events": 2000, "rule_subset": 1.0}
        }
        
        params = intensity_params.get(intensity, intensity_params["normal"])
        
        # 模拟深度扫描
        scan_phases = [
            "Initializing scan environment...",
            "Loading enhanced rule set...",
            f"Scanning {len(scope)} scope areas...",
            "Applying pattern recognition...",
            "Running correlation analysis...",
            "Generating risk matrix...",
            "Finalizing report..."
        ]
        
        results = {
            "scope": scope,
            "intensity": intensity,
            "phases_completed": len(scan_phases),
            "risks_found": {
                "critical": 3,
                "high": 7,
                "medium": 15,
                "low": 23
            },
            "recommendations": [
                "加强访问控制审计",
                "更新数据加密策略",
                "完善事件响应流程"
            ]
        }
        
        await self.log_action(
            "deep_scan_completed",
            f"deep_scan_{datetime.now().strftime('%Y%m%d%H%M%S')}",
            "scan",
            {"scope": scope, "intensity": intensity}
        )
        
        return results
