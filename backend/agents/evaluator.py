"""
Smart Risk Guardian - 智能风控卫士
Evaluator Agent（评估）- 风险评分、影响分析、关联风险挖掘
"""
import asyncio
import logging
from datetime import datetime
from typing import List, Dict, Any, Optional, Tuple
from dataclasses import dataclass
from collections import defaultdict

from models import (
    RiskEvent, RiskAssessment, RiskLevel, RiskCategory,
    AuditLog, AuditStatus
)
from database import Database
from task_queue import TaskQueue

logger = logging.getLogger(__name__)


@dataclass
class RiskFactors:
    """风险因子分析"""
    technical_factors: Dict[str, float]
    business_factors: Dict[str, float]
    environmental_factors: Dict[str, float]
    historical_factors: Dict[str, float]


class EvaluatorAgent:
    """
    Evaluator Agent（评估Agent）
    
    核心能力：
    1. 风险评分计算
    2. 影响范围分析
    3. 关联风险挖掘
    4. 多维度风险因子提取
    """
    
    def __init__(self, db: Database, task_queue: TaskQueue):
        self.name = "Evaluator Agent"
        self.db = db
        self.task_queue = task_queue
        
        # 风险评分权重配置
        self.score_weights = {
            "base_severity": 0.25,
            "likelihood": 0.25,
            "impact": 0.30,
            "velocity": 0.10,
            "persistence": 0.10
        }
        
        # 影响范围系数
        self.impact_coefficients = {
            "user_impact": 0.3,
            "financial_impact": 0.35,
            "operational_impact": 0.2,
            "reputational_impact": 0.15
        }
        
    async def log_action(self, action: str, target_id: str, target_type: str, details: Dict[str, Any]):
        """记录审计日志"""
        log = AuditLog(
            event_type="evaluator_activity",
            agent_name=self.name,
            action=action,
            target_id=target_id,
            target_type=target_type,
            details=details,
            status=AuditStatus.COMPLETED
        )
        self.db.create_audit_log(log)
    
    async def assess_risk(self, risk_event: RiskEvent) -> RiskAssessment:
        """
        评估单个风险事件 - 核心长链推理方法
        
        推理链：
        1. 提取风险特征
        2. 计算基础评分
        3. 评估影响范围
        4. 分析发生可能性
        5. 挖掘关联风险
        6. 生成综合评分
        7. 提供处置建议
        """
        logger.info(f"[{self.name}] Assessing risk: {risk_event.title}")
        
        reasoning_chain = []
        
        # ========== 推理步骤1：风险特征提取 ==========
        reasoning_chain.append("Step 1: Extracting risk characteristics...")
        
        features = self._extract_risk_features(risk_event)
        reasoning_chain.append(f"  - Extracted {len(features)} risk features")
        reasoning_chain.append(f"  - Risk category: {risk_event.category.value}")
        reasoning_chain.append(f"  - Base severity: {risk_event.level.value}")
        
        # ========== 推理步骤2：多维度因子分析 ==========
        reasoning_chain.append("Step 2: Analyzing multi-dimensional risk factors...")
        
        risk_factors = await self._analyze_risk_factors(risk_event, features)
        
        reasoning_chain.append("  - Technical factors analyzed:")
        for factor, score in risk_factors.technical_factors.items():
            reasoning_chain.append(f"    * {factor}: {score:.2f}")
        
        reasoning_chain.append("  - Business factors analyzed:")
        for factor, score in risk_factors.business_factors.items():
            reasoning_chain.append(f"    * {factor}: {score:.2f}")
        
        # ========== 推理步骤3：影响范围评估 ==========
        reasoning_chain.append("Step 3: Evaluating impact scope...")
        
        impact_analysis = await self._evaluate_impact_scope(risk_event, features)
        
        reasoning_chain.append(f"  - Affected business areas: {impact_analysis['affected_areas']}")
        reasoning_chain.append(f"  - Impact score: {impact_analysis['total_impact_score']:.2f}")
        reasoning_chain.append(f"  - Stakeholders involved: {impact_analysis['stakeholders']}")
        
        # ========== 推理步骤4：发生可能性分析 ==========
        reasoning_chain.append("Step 4: Assessing likelihood of occurrence...")
        
        likelihood_score = await self._assess_likelihood(risk_event, risk_factors)
        reasoning_chain.append(f"  - Likelihood score: {likelihood_score:.2f}")
        
        # ========== 推理步骤5：关联风险挖掘 ==========
        reasoning_chain.append("Step 5: Mining related risks...")
        
        related_risks = await self._mine_related_risks(risk_event)
        reasoning_chain.append(f"  - Found {len(related_risks)} related risks")
        
        # ========== 推理步骤6：综合评分计算 ==========
        reasoning_chain.append("Step 6: Calculating comprehensive risk score...")
        
        # 计算各维度得分
        impact_score = impact_analysis['total_impact_score']
        
        # 综合评分公式
        comprehensive_score = (
            self.score_weights["base_severity"] * self._severity_to_score(risk_event.level) +
            self.score_weights["likelihood"] * likelihood_score +
            self.score_weights["impact"] * impact_score +
            self.score_weights["velocity"] * features.get("velocity_score", 0.5) +
            self.score_weights["persistence"] * features.get("persistence_score", 0.5)
        )
        
        # 归一化到0-100
        final_score = min(100, comprehensive_score * 100)
        
        reasoning_chain.append(f"  - Comprehensive score: {final_score:.2f}")
        reasoning_chain.append(f"  - Score breakdown: base={self._severity_to_score(risk_event.level):.2f}, "
                              f"likelihood={likelihood_score:.2f}, impact={impact_score:.2f}")
        
        # ========== 推理步骤7：生成处置建议 ==========
        reasoning_chain.append("Step 7: Generating mitigation recommendations...")
        
        recommendations = await self._generate_recommendations(
            risk_event, comprehensive_score, impact_analysis, related_risks
        )
        
        for rec in recommendations:
            reasoning_chain.append(f"  - Recommendation: {rec}")
        
        # 创建评估记录
        assessment = RiskAssessment(
            risk_event_id=risk_event.id,
            score=final_score,
            impact_score=impact_score * 100,
            likelihood_score=likelihood_score * 100,
            affected_business_areas=impact_analysis['affected_areas'],
            related_risks=related_risks,
            factors={
                "technical": risk_factors.technical_factors,
                "business": risk_factors.business_factors,
                "environmental": risk_factors.environmental_factors,
                "historical": risk_factors.historical_factors,
                "reasoning_chain": reasoning_chain
            },
            recommendations=recommendations,
            assessed_by=self.name
        )
        
        # 保存到数据库
        self.db.create_risk_assessment(assessment)
        
        # 更新风险事件状态
        self.db.update_risk_event_status(risk_event.id, "assessed")
        
        # 记录审计日志
        await self.log_action(
            "risk_assessed",
            risk_event.id,
            "risk_event",
            {
                "score": final_score,
                "impact_score": impact_score,
                "likelihood_score": likelihood_score,
                "related_risks_count": len(related_risks),
                "recommendations_count": len(recommendations)
            }
        )
        
        return assessment
    
    def _extract_risk_features(self, event: RiskEvent) -> Dict[str, float]:
        """提取风险特征"""
        features = {
            "event_age_hours": (datetime.now() - event.created_at).total_seconds() / 3600,
            "affected_asset_count": len(event.affected_assets),
            "indicator_count": len(event.indicators),
            "has_tags": len(event.tags) > 0,
            "metadata_completeness": len(event.agent_metadata) / 10 if event.agent_metadata else 0
        }
        
        # 计算速度和持久性分数
        features["velocity_score"] = min(1.0, features["affected_asset_count"] / 10)
        features["persistence_score"] = min(1.0, features["indicator_count"] / 5)
        
        return features
    
    async def _analyze_risk_factors(
        self,
        event: RiskEvent,
        features: Dict[str, float]
    ) -> RiskFactors:
        """分析多维度风险因子"""
        
        # 技术因子
        technical_factors = {
            "technical_complexity": self._severity_to_score(event.level) * 0.8,
            "detection_difficulty": 0.5 if event.detected_at else 0.8,
            "remediation_complexity": 0.6 + (len(event.indicators) * 0.05),
            "exploitability": 0.7 if event.level in [RiskLevel.CRITICAL, RiskLevel.HIGH] else 0.4,
            "indicator_clarity": len(event.indicators) / 10
        }
        
        # 业务因子
        business_factors = {
            "revenue_impact_potential": 0.7 if event.category == RiskCategory.FRAUD else 0.5,
            "customer_impact_potential": 0.6 if "user" in str(event.affected_assets).lower() else 0.3,
            "operational_disruption": 0.5 if event.category == RiskCategory.OPERATIONAL else 0.3,
            "regulatory_impact": 0.8 if event.category == RiskCategory.COMPLIANCE else 0.2
        }
        
        # 环境因子
        environmental_factors = {
            "threat_landscape": 0.6,
            "seasonal_factor": 0.5,
            "industry_specific_risk": 0.5,
            "geopolitical_factor": 0.3
        }
        
        # 历史因子
        historical_factors = {
            "historical_frequency": 0.3,
            "similar_incidents": 0.2,
            "trend_direction": 0.4,
            "past_effectiveness": 0.5
        }
        
        # 从事件指标中提取更多信息
        if "threat_level" in event.indicators:
            environmental_factors["threat_landscape"] = event.indicators["threat_level"]
        
        if "season" in event.indicators:
            environmental_factors["seasonal_factor"] = event.indicators["season"]
        
        return RiskFactors(
            technical_factors=technical_factors,
            business_factors=business_factors,
            environmental_factors=environmental_factors,
            historical_factors=historical_factors
        )
    
    async def _evaluate_impact_scope(
        self,
        event: RiskEvent,
        features: Dict[str, float]
    ) -> Dict[str, Any]:
        """评估影响范围"""
        
        affected_areas = []
        stakeholders = []
        impact_scores = {}
        
        # 基于风险类别确定影响领域
        category_impacts = {
            RiskCategory.SECURITY: ["IT Security", "Infrastructure", "Data Protection"],
            RiskCategory.COMPLIANCE: ["Legal", "Regulatory Affairs", "Data Privacy"],
            RiskCategory.FRAUD: ["Finance", "Customer Trust", "Legal"],
            RiskCategory.OPERATIONAL: ["Operations", "Customer Service", "Supply Chain"],
            RiskCategory.TECHNICAL: ["IT", "Development", "Infrastructure"],
            RiskCategory.REPUTATIONAL: ["Marketing", "PR", "Customer Relations"]
        }
        
        affected_areas = category_impacts.get(event.category, ["General"])
        
        # 计算各维度影响分数
        impact_scores["user_impact"] = min(1.0, features["affected_asset_count"] * 0.1)
        impact_scores["financial_impact"] = self._severity_to_score(event.level) * 0.8
        impact_scores["operational_impact"] = 0.5 if event.category == RiskCategory.OPERATIONAL else 0.3
        impact_scores["reputational_impact"] = 0.6 if event.level == RiskLevel.CRITICAL else 0.3
        
        # 计算加权总分
        total_impact_score = sum(
            self.impact_coefficients[key] * score
            for key, score in impact_scores.items()
        )
        
        # 确定相关利益方
        stakeholder_mapping = {
            "IT Security": ["CISO", "IT Director"],
            "Finance": ["CFO", "Finance Director"],
            "Legal": ["General Counsel", "Legal Team"],
            "Operations": ["COO", "Operations Manager"],
            "Customer Service": ["Customer Success Lead"],
            "Marketing": ["CMO", "Marketing Director"],
            "Data Protection": ["DPO", "Privacy Team"]
        }
        
        for area in affected_areas:
            if area in stakeholder_mapping:
                stakeholders.extend(stakeholder_mapping[area])
        
        return {
            "affected_areas": affected_areas,
            "stakeholders": list(set(stakeholders)),
            "impact_scores": impact_scores,
            "total_impact_score": total_impact_score
        }
    
    async def _assess_likelihood(
        self,
        event: RiskEvent,
        factors: RiskFactors
    ) -> float:
        """评估风险发生可能性"""
        
        # 基础可能性
        base_likelihood = self._severity_to_score(event.level) * 0.5
        
        # 技术因素调整
        tech_factor = sum(factors.technical_factors.values()) / len(factors.technical_factors)
        
        # 历史因素调整
        hist_factor = sum(factors.historical_factors.values()) / len(factors.historical_factors)
        
        # 环境因素调整
        env_factor = sum(factors.environmental_factors.values()) / len(factors.environmental_factors)
        
        # 计算最终可能性
        likelihood = (
            base_likelihood * 0.4 +
            tech_factor * 0.3 +
            hist_factor * 0.2 +
            env_factor * 0.1
        )
        
        return min(1.0, max(0.0, likelihood))
    
    async def _mine_related_risks(self, event: RiskEvent) -> List[str]:
        """挖掘关联风险"""
        related_risks = []
        
        # 获取历史风险事件
        all_events = self.db.get_risk_events(limit=100)
        
        # 查找关联风险
        for other_event in all_events:
            if other_event.id == event.id:
                continue
            
            # 类别关联
            if other_event.category == event.category:
                related_risks.append(other_event.id)
                continue
            
            # 资产关联
            common_assets = set(event.affected_assets) & set(other_event.affected_assets)
            if common_assets:
                related_risks.append(other_event.id)
                continue
            
            # 标签关联
            common_tags = set(event.tags) & set(other_event.tags)
            if len(common_tags) >= 2:
                related_risks.append(other_event.id)
        
        return related_risks[:10]  # 最多返回10个关联风险
    
    async def _generate_recommendations(
        self,
        event: RiskEvent,
        risk_score: float,
        impact_analysis: Dict[str, Any],
        related_risks: List[str]
    ) -> List[str]:
        """生成处置建议"""
        recommendations = []
        
        # 基于风险等级的建议
        if event.level == RiskLevel.CRITICAL:
            recommendations.append("立即启动应急响应流程")
            recommendations.append("通知高管层和董事会")
            recommendations.append("考虑外部专家介入")
        
        if event.level in [RiskLevel.CRITICAL, RiskLevel.HIGH]:
            recommendations.append("隔离受影响系统，防止风险扩散")
            recommendations.append("收集完整的事件证据链")
        
        # 基于风险评分
        if risk_score > 0.7:
            recommendations.append("优先处理此风险")
            recommendations.append("分配专项资源进行处置")
        
        # 基于影响领域
        if "Finance" in impact_analysis["affected_areas"]:
            recommendations.append("立即冻结相关账户")
            recommendations.append("启动财务审计")
        
        if "IT Security" in impact_analysis["affected_areas"]:
            recommendations.append("进行安全漏洞扫描")
            recommendations.append("更新安全规则和防火墙配置")
        
        # 基于关联风险
        if related_risks:
            recommendations.append(f"检查{len(related_risks)}个关联风险事件")
            recommendations.append("考虑进行批量风险处置")
        
        # 基于风险类别
        if event.category == RiskCategory.COMPLIANCE:
            recommendations.append("通知合规团队")
            recommendations.append("准备监管报告")
        
        if event.category == RiskCategory.FRAUD:
            recommendations.append("通知反欺诈团队")
            recommendations.append("保全交易证据")
        
        # 通用建议
        recommendations.append("持续监控风险发展态势")
        recommendations.append("更新风险数据库")
        
        return recommendations
    
    def _severity_to_score(self, level: RiskLevel) -> float:
        """将风险等级转换为分数"""
        scores = {
            RiskLevel.CRITICAL: 1.0,
            RiskLevel.HIGH: 0.75,
            RiskLevel.MEDIUM: 0.5,
            RiskLevel.LOW: 0.25,
            RiskLevel.INFO: 0.1
        }
        return scores.get(level, 0.5)
    
    async def batch_assess(self, event_ids: List[str]) -> List[RiskAssessment]:
        """
        批量评估风险
        
        推理链：
        1. 批量获取风险事件
        2. 并行评估
        3. 聚合结果
        4. 排序输出
        """
        logger.info(f"[{self.name}] Starting batch assessment of {len(event_ids)} events...")
        
        assessments = []
        
        for event_id in event_ids:
            event = self.db.get_risk_event_by_id(event_id)
            if event and event.status == "detected":
                assessment = await self.assess_risk(event)
                assessments.append(assessment)
        
        # 按评分排序
        assessments.sort(key=lambda x: x.score, reverse=True)
        
        await self.log_action(
            "batch_assessment_completed",
            f"batch_{datetime.now().strftime('%Y%m%d%H%M%S')}",
            "batch_assessment",
            {"events_assessed": len(assessments)}
        )
        
        return assessments
    
    async def prioritize_risks(self, limit: int = 10) -> List[Tuple[RiskEvent, RiskAssessment]]:
        """
        风险优先级排序
        
        返回评分最高的风险事件及其评估结果
        """
        # 获取所有未解决的风险事件
        events = self.db.get_risk_events(limit=100)
        
        prioritized = []
        
        for event in events:
            if event.status in ["detected", "assessed"]:
                assessments = self.db.get_assessments_by_event(event.id)
                if assessments:
                    # 使用最新的评估
                    latest = max(assessments, key=lambda a: a.score)
                    prioritized.append((event, latest))
                else:
                    # 尚未评估，先评估
                    assessment = await self.assess_risk(event)
                    prioritized.append((event, assessment))
        
        # 按评分排序
        prioritized.sort(key=lambda x: x[1].score, reverse=True)
        
        return prioritized[:limit]
    
    async def generate_risk_matrix(self) -> Dict[str, Any]:
        """
        生成风险矩阵
        
        推理链：
        1. 获取所有风险事件和评估
        2. 计算风险分布
        3. 生成矩阵数据
        """
        logger.info(f"[{self.name}] Generating risk matrix...")
        
        events = self.db.get_risk_events(limit=100)
        matrix_data = {
            "critical_high_impact": [],
            "high_medium_impact": [],
            "medium_low_impact": [],
            "low_impact": []
        }
        
        for event in events:
            assessments = self.db.get_assessments_by_event(event.id)
            if assessments:
                assessment = assessments[0]
                
                if event.level in [RiskLevel.CRITICAL] and assessment.impact_score > 70:
                    matrix_data["critical_high_impact"].append({
                        "event_id": event.id,
                        "title": event.title,
                        "level": event.level.value,
                        "score": assessment.score
                    })
                elif event.level == RiskLevel.HIGH and assessment.impact_score > 50:
                    matrix_data["high_medium_impact"].append({
                        "event_id": event.id,
                        "title": event.title,
                        "level": event.level.value,
                        "score": assessment.score
                    })
                elif event.level == RiskLevel.MEDIUM:
                    matrix_data["medium_low_impact"].append({
                        "event_id": event.id,
                        "title": event.title,
                        "level": event.level.value,
                        "score": assessment.score
                    })
                else:
                    matrix_data["low_impact"].append({
                        "event_id": event.id,
                        "title": event.title,
                        "level": event.level.value,
                        "score": assessment.score
                    })
        
        return matrix_data
