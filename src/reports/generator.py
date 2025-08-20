"""
报告生成器
"""
import os
import json
import csv
from datetime import datetime, timedelta
from typing import List, Dict, Any, Optional
import logging
from pathlib import Path
import plotly.graph_objects as go
import plotly.express as px
from plotly.subplots import make_subplots
import pandas as pd
from jinja2 import Environment, FileSystemLoader
from ..core.models import SecurityEvent, SecurityReport, SecurityLevel, EventType

logger = logging.getLogger(__name__)

class ReportGenerator:
    """报告生成器"""
    
    def __init__(self, output_dir: str, template_dir: str):
        self.output_dir = Path(output_dir)
        self.template_dir = Path(template_dir)
        self.output_dir.mkdir(parents=True, exist_ok=True)
        
        # 初始化Jinja2环境
        self.jinja_env = Environment(
            loader=FileSystemLoader(str(self.template_dir)),
            autoescape=True
        )
    
    def generate_report(self, events: List[SecurityEvent], report_type: str = "html") -> str:
        """生成报告"""
        # 创建报告对象
        report = SecurityReport(
            id=f"report_{datetime.now().strftime('%Y%m%d_%H%M%S')}",
            title=f"GitHubSentinel 安全报告 - {datetime.now().strftime('%Y-%m-%d')}",
            summary=self._generate_summary(events),
            period_start=datetime.now() - timedelta(days=7),
            period_end=datetime.now(),
        )
        
        # 添加事件
        for event in events:
            report.add_event(event)
        
        # 生成统计信息
        report.generate_statistics()
        
        # 生成建议
        report.recommendations = self._generate_recommendations(report)
        
        # 根据类型生成报告
        if report_type == "html":
            return self._generate_html_report(report)
        elif report_type == "json":
            return self._generate_json_report(report)
        elif report_type == "csv":
            return self._generate_csv_report(report)
        elif report_type == "pdf":
            return self._generate_pdf_report(report)
        else:
            raise ValueError(f"不支持的报告类型: {report_type}")
    
    def _generate_summary(self, events: List[SecurityEvent]) -> str:
        """生成报告摘要"""
        if not events:
            return "本报告期间未发现安全事件。"
        
        total_events = len(events)
        critical_events = len([e for e in events if e.security_level == SecurityLevel.CRITICAL])
        high_events = len([e for e in events if e.security_level == SecurityLevel.HIGH])
        
        summary = f"本报告期间共发现 {total_events} 个安全事件。"
        if critical_events > 0:
            summary += f" 其中 {critical_events} 个为严重级别事件，"
        if high_events > 0:
            summary += f"{high_events} 个为高级别事件。"
        
        summary += " 建议及时关注和处理这些安全威胁。"
        return summary
    
    def _generate_recommendations(self, report: SecurityReport) -> List[str]:
        """生成安全建议"""
        recommendations = []
        
        # 基于事件类型生成建议
        event_types = [event.event_type for event in report.events]
        
        if EventType.VULNERABILITY in event_types:
            recommendations.append("定期更新软件依赖，及时修复已知漏洞")
            recommendations.append("建立漏洞响应机制，制定修复时间表")
        
        if EventType.MALWARE in event_types:
            recommendations.append("加强恶意软件检测和防护措施")
            recommendations.append("定期进行安全扫描和代码审查")
        
        if EventType.PHISHING in event_types:
            recommendations.append("加强员工安全意识培训")
            recommendations.append("实施多因素认证和访问控制")
        
        if EventType.DATA_BREACH in event_types:
            recommendations.append("加强数据保护和加密措施")
            recommendations.append("建立数据泄露应急响应计划")
        
        if EventType.DEPENDENCY_ISSUE in event_types:
            recommendations.append("建立依赖管理策略，定期审查第三方组件")
            recommendations.append("使用自动化工具检测依赖漏洞")
        
        # 基于安全级别生成建议
        critical_events = [e for e in report.events if e.security_level == SecurityLevel.CRITICAL]
        if critical_events:
            recommendations.append("立即处理严重级别安全事件，优先修复关键漏洞")
        
        # 通用建议
        recommendations.extend([
            "建立完善的安全监控和告警机制",
            "定期进行安全评估和渗透测试",
            "制定安全事件响应流程和应急预案",
            "加强日志监控和异常行为检测"
        ])
        
        return recommendations[:10]  # 限制建议数量
    
    def _generate_html_report(self, report: SecurityReport) -> str:
        """生成HTML报告"""
        try:
            # 生成图表
            charts = self._generate_charts(report)
            
            # 渲染模板
            template = self.jinja_env.get_template("report_template.html")
            html_content = template.render(
                report=report,
                charts=charts,
                generated_at=datetime.now().strftime("%Y-%m-%d %H:%M:%S")
            )
            
            # 保存文件
            filename = f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.html"
            filepath = self.output_dir / filename
            
            with open(filepath, 'w', encoding='utf-8') as f:
                f.write(html_content)
            
            logger.info(f"HTML报告已生成: {filepath}")
            return str(filepath)
            
        except Exception as e:
            logger.error(f"生成HTML报告失败: {e}")
            raise
    
    def _generate_json_report(self, report: SecurityReport) -> str:
        """生成JSON报告"""
        try:
            filename = f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.json"
            filepath = self.output_dir / filename
            
            with open(filepath, 'w', encoding='utf-8') as f:
                json.dump(report.to_dict(), f, ensure_ascii=False, indent=2)
            
            logger.info(f"JSON报告已生成: {filepath}")
            return str(filepath)
            
        except Exception as e:
            logger.error(f"生成JSON报告失败: {e}")
            raise
    
    def _generate_csv_report(self, report: SecurityReport) -> str:
        """生成CSV报告"""
        try:
            filename = f"security_report_{datetime.now().strftime('%Y%m%d_%H%M%S')}.csv"
            filepath = self.output_dir / filename
            
            with open(filepath, 'w', newline='', encoding='utf-8') as f:
                writer = csv.writer(f)
                
                # 写入表头
                writer.writerow([
                    "ID", "标题", "描述", "事件类型", "安全级别", "来源类型",
                    "来源URL", "仓库", "作者", "标签", "创建时间"
                ])
                
                # 写入事件数据
                for event in report.events:
                    writer.writerow([
                        event.id,
                        event.title,
                        event.description,
                        event.event_type.value,
                        event.security_level.value,
                        event.source_type.value,
                        event.source_url,
                        event.repository or "",
                        event.author or "",
                        ", ".join(event.tags),
                        event.created_at.strftime("%Y-%m-%d %H:%M:%S")
                    ])
            
            logger.info(f"CSV报告已生成: {filepath}")
            return str(filepath)
            
        except Exception as e:
            logger.error(f"生成CSV报告失败: {e}")
            raise
    
    def _generate_pdf_report(self, report: SecurityReport) -> str:
        """生成PDF报告（简化版，实际项目中可以使用weasyprint等库）"""
        try:
            # 先生成HTML报告
            html_file = self._generate_html_report(report)
            
            # 这里可以添加HTML转PDF的逻辑
            # 为了简化，我们返回HTML文件路径
            logger.info(f"PDF报告生成功能待实现，已生成HTML版本: {html_file}")
            return html_file
            
        except Exception as e:
            logger.error(f"生成PDF报告失败: {e}")
            raise
    
    def _generate_charts(self, report: SecurityReport) -> Dict[str, str]:
        """生成图表"""
        charts = {}
        
        try:
            # 按安全级别统计图表
            if report.statistics.get("events_by_level"):
                fig_level = px.pie(
                    values=list(report.statistics["events_by_level"].values()),
                    names=list(report.statistics["events_by_level"].keys()),
                    title="安全事件按级别分布"
                )
                charts["security_level"] = fig_level.to_html(include_plotlyjs=False)
            
            # 按事件类型统计图表
            if report.statistics.get("events_by_type"):
                fig_type = px.bar(
                    x=list(report.statistics["events_by_type"].keys()),
                    y=list(report.statistics["events_by_type"].values()),
                    title="安全事件按类型分布"
                )
                charts["event_type"] = fig_type.to_html(include_plotlyjs=False)
            
            # 时间趋势图表
            if report.events:
                df = pd.DataFrame([
                    {
                        "date": event.created_at.date(),
                        "level": event.security_level.value,
                        "type": event.event_type.value
                    }
                    for event in report.events
                ])
                
                fig_trend = px.line(
                    df.groupby("date").size().reset_index(name="count"),
                    x="date",
                    y="count",
                    title="安全事件时间趋势"
                )
                charts["trend"] = fig_trend.to_html(include_plotlyjs=False)
                
        except Exception as e:
            logger.error(f"生成图表失败: {e}")
        
        return charts
    
    def generate_dashboard_data(self, events: List[SecurityEvent]) -> Dict[str, Any]:
        """生成仪表板数据"""
        if not events:
            return {
                "total_events": 0,
                "events_by_level": {},
                "events_by_type": {},
                "recent_events": []
            }
        
        # 统计信息
        events_by_level = {}
        events_by_type = {}
        
        for event in events:
            level = event.security_level.value
            event_type = event.event_type.value
            
            events_by_level[level] = events_by_level.get(level, 0) + 1
            events_by_type[event_type] = events_by_type.get(event_type, 0) + 1
        
        # 最近事件
        recent_events = sorted(events, key=lambda x: x.created_at, reverse=True)[:10]
        
        return {
            "total_events": len(events),
            "events_by_level": events_by_level,
            "events_by_type": events_by_type,
            "recent_events": [event.to_dict() for event in recent_events]
        }
