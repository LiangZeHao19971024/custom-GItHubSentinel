"""
报告生成器单元测试
"""
import pytest
import tempfile
import os
from pathlib import Path
from datetime import datetime, timedelta
from unittest.mock import patch, MagicMock

from src.core.models import SecurityEvent, SecurityLevel, EventType, SourceType, SecurityReport
from src.reports.generator import ReportGenerator

class TestReportGenerator:
    """测试报告生成器"""
    
    def setup_method(self):
        """设置测试环境"""
        # 创建临时目录
        self.temp_dir = tempfile.mkdtemp()
        self.output_dir = os.path.join(self.temp_dir, "reports")
        self.template_dir = os.path.join(self.temp_dir, "templates")
        
        # 创建目录
        os.makedirs(self.output_dir, exist_ok=True)
        os.makedirs(self.template_dir, exist_ok=True)
        
        # 创建简单的HTML模板
        template_content = """
        <!DOCTYPE html>
        <html>
        <head><title>{{ report.title }}</title></head>
        <body>
            <h1>{{ report.title }}</h1>
            <p>{{ report.summary }}</p>
            <p>生成时间: {{ generated_at }}</p>
        </body>
        </html>
        """
        
        with open(os.path.join(self.template_dir, "report_template.html"), "w", encoding="utf-8") as f:
            f.write(template_content)
        
        # 创建报告生成器
        self.generator = ReportGenerator(self.output_dir, self.template_dir)
        
        # 创建测试事件
        self.test_events = [
            SecurityEvent(
                id="1",
                title="测试漏洞1",
                description="这是一个测试漏洞",
                event_type=EventType.VULNERABILITY,
                security_level=SecurityLevel.HIGH,
                source_type=SourceType.GITHUB_API,
                source_url="https://example.com/1",
                repository="test/repo1",
                author="test_user1",
                tags=["test", "vulnerability"],
                metadata={"key1": "value1"}
            ),
            SecurityEvent(
                id="2",
                title="测试恶意软件",
                description="这是一个测试恶意软件",
                event_type=EventType.MALWARE,
                security_level=SecurityLevel.CRITICAL,
                source_type=SourceType.RSS_FEED,
                source_url="https://example.com/2",
                repository="test/repo2",
                author="test_user2",
                tags=["test", "malware"],
                metadata={"key2": "value2"}
            ),
            SecurityEvent(
                id="3",
                title="测试钓鱼攻击",
                description="这是一个测试钓鱼攻击",
                event_type=EventType.PHISHING,
                security_level=SecurityLevel.MEDIUM,
                source_type=SourceType.WEB_SCRAPING,
                source_url="https://example.com/3",
                repository="test/repo3",
                author="test_user3",
                tags=["test", "phishing"],
                metadata={"key3": "value3"}
            )
        ]
    
    def teardown_method(self):
        """清理测试环境"""
        import shutil
        shutil.rmtree(self.temp_dir)
    
    def test_report_generator_initialization(self):
        """测试报告生成器初始化"""
        assert self.generator.output_dir == Path(self.output_dir)
        assert self.generator.template_dir == Path(self.template_dir)
        assert self.generator.jinja_env is not None
    
    def test_generate_summary(self):
        """测试生成摘要"""
        summary = self.generator._generate_summary(self.test_events)
        
        assert "3 个安全事件" in summary
        assert "1 个为严重级别事件" in summary
        assert "1 个为高级别事件" in summary
        assert "建议及时关注" in summary
    
    def test_generate_summary_empty_events(self):
        """测试空事件的摘要生成"""
        summary = self.generator._generate_summary([])
        assert "未发现安全事件" in summary
    
    def test_generate_recommendations(self):
        """测试生成建议"""
        # 创建包含不同类型事件的报告
        report = SecurityReport(
            id="test_report",
            title="测试报告",
            summary="测试摘要",
            period_start=datetime.now() - timedelta(days=7),
            period_end=datetime.now()
        )
        
        for event in self.test_events:
            report.add_event(event)
        
        recommendations = self.generator._generate_recommendations(report)
        
        assert len(recommendations) > 0
        assert any("漏洞" in rec for rec in recommendations)
        assert any("恶意软件" in rec for rec in recommendations)
        assert any("钓鱼" in rec for rec in recommendations)
    
    def test_generate_json_report(self):
        """测试生成JSON报告"""
        report_path = self.generator.generate_report(self.test_events, "json")
        
        assert report_path.endswith(".json")
        assert os.path.exists(report_path)
        
        # 验证JSON内容
        import json
        with open(report_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        
        assert data["title"] is not None
        assert data["summary"] is not None
        assert len(data["events"]) == 3
        assert data["events"][0]["title"] == "测试漏洞1"
    
    def test_generate_csv_report(self):
        """测试生成CSV报告"""
        report_path = self.generator.generate_report(self.test_events, "csv")
        
        assert report_path.endswith(".csv")
        assert os.path.exists(report_path)
        
        # 验证CSV内容
        import csv
        with open(report_path, "r", encoding="utf-8") as f:
            reader = csv.reader(f)
            rows = list(reader)
        
        assert len(rows) == 4  # 表头 + 3个事件
        assert rows[0][0] == "ID"
        assert rows[1][1] == "测试漏洞1"
        assert rows[2][1] == "测试恶意软件"
        assert rows[3][1] == "测试钓鱼攻击"
    
    def test_generate_html_report(self):
        """测试生成HTML报告"""
        report_path = self.generator.generate_report(self.test_events, "html")
        
        assert report_path.endswith(".html")
        assert os.path.exists(report_path)
        
        # 验证HTML内容
        with open(report_path, "r", encoding="utf-8") as f:
            content = f.read()
        
        assert "GitHubSentinel 安全报告" in content
        assert "测试摘要" in content
        assert "生成时间" in content
    
    def test_generate_pdf_report(self):
        """测试生成PDF报告（简化版）"""
        report_path = self.generator.generate_report(self.test_events, "pdf")
        
        # PDF功能简化实现，实际返回HTML文件
        assert report_path.endswith(".html")
        assert os.path.exists(report_path)
    
    def test_invalid_report_type(self):
        """测试无效的报告类型"""
        with pytest.raises(ValueError, match="不支持的报告类型"):
            self.generator.generate_report(self.test_events, "invalid_type")
    
    @patch('src.reports.generator.px')
    def test_generate_charts(self, mock_px):
        """测试生成图表"""
        # 模拟plotly图表
        mock_fig = MagicMock()
        mock_fig.to_html.return_value = "<div>Mock Chart</div>"
        mock_px.pie.return_value = mock_fig
        mock_px.bar.return_value = mock_fig
        mock_px.line.return_value = mock_fig
        
        # 创建报告对象
        report = SecurityReport(
            id="test_report",
            title="测试报告",
            summary="测试摘要",
            period_start=datetime.now() - timedelta(days=7),
            period_end=datetime.now()
        )
        
        for event in self.test_events:
            report.add_event(event)
        
        report.generate_statistics()
        
        charts = self.generator._generate_charts(report)
        
        assert "security_level" in charts
        assert "event_type" in charts
        assert "trend" in charts
        assert all(chart == "<div>Mock Chart</div>" for chart in charts.values())
    
    def test_generate_dashboard_data(self):
        """测试生成仪表板数据"""
        dashboard_data = self.generator.generate_dashboard_data(self.test_events)
        
        assert dashboard_data["total_events"] == 3
        assert dashboard_data["events_by_level"]["high"] == 1
        assert dashboard_data["events_by_level"]["critical"] == 1
        assert dashboard_data["events_by_level"]["medium"] == 1
        assert dashboard_data["events_by_type"]["vulnerability"] == 1
        assert dashboard_data["events_by_type"]["malware"] == 1
        assert dashboard_data["events_by_type"]["phishing"] == 1
        assert len(dashboard_data["recent_events"]) == 3
    
    def test_generate_dashboard_data_empty(self):
        """测试空数据的仪表板数据生成"""
        dashboard_data = self.generator.generate_dashboard_data([])
        
        assert dashboard_data["total_events"] == 0
        assert dashboard_data["events_by_level"] == {}
        assert dashboard_data["events_by_type"] == {}
        assert dashboard_data["recent_events"] == []
    
    def test_report_with_statistics(self):
        """测试带统计信息的报告"""
        report_path = self.generator.generate_report(self.test_events, "json")
        
        import json
        with open(report_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        
        # 验证统计信息
        assert "statistics" in data
        assert data["statistics"]["total_events"] == 3
        assert data["statistics"]["critical_events"] == 1
        assert data["statistics"]["high_events"] == 1
        assert "events_by_level" in data["statistics"]
        assert "events_by_type" in data["statistics"]
    
    def test_report_with_recommendations(self):
        """测试带建议的报告"""
        report_path = self.generator.generate_report(self.test_events, "json")
        
        import json
        with open(report_path, "r", encoding="utf-8") as f:
            data = json.load(f)
        
        # 验证建议
        assert "recommendations" in data
        assert len(data["recommendations"]) > 0
        assert isinstance(data["recommendations"], list)

class TestSecurityReport:
    """测试安全报告模型"""
    
    def test_security_report_creation(self):
        """测试安全报告创建"""
        report = SecurityReport(
            id="test_report",
            title="测试报告",
            summary="测试摘要",
            period_start=datetime.now() - timedelta(days=7),
            period_end=datetime.now()
        )
        
        assert report.id == "test_report"
        assert report.title == "测试报告"
        assert report.summary == "测试摘要"
        assert len(report.events) == 0
        assert len(report.recommendations) == 0
    
    def test_add_event(self):
        """测试添加事件"""
        report = SecurityReport(
            id="test_report",
            title="测试报告",
            summary="测试摘要",
            period_start=datetime.now() - timedelta(days=7),
            period_end=datetime.now()
        )
        
        event = SecurityEvent(
            id="1",
            title="测试事件",
            description="测试描述",
            event_type=EventType.VULNERABILITY,
            security_level=SecurityLevel.HIGH,
            source_type=SourceType.GITHUB_API,
            source_url="https://example.com"
        )
        
        report.add_event(event)
        assert len(report.events) == 1
        assert report.events[0] == event
    
    def test_generate_statistics(self):
        """测试生成统计信息"""
        report = SecurityReport(
            id="test_report",
            title="测试报告",
            summary="测试摘要",
            period_start=datetime.now() - timedelta(days=7),
            period_end=datetime.now()
        )
        
        # 添加不同类型和级别的事件
        events = [
            SecurityEvent(
                id="1",
                title="高危漏洞",
                description="描述1",
                event_type=EventType.VULNERABILITY,
                security_level=SecurityLevel.HIGH,
                source_type=SourceType.GITHUB_API,
                source_url="https://example.com/1"
            ),
            SecurityEvent(
                id="2",
                title="严重恶意软件",
                description="描述2",
                event_type=EventType.MALWARE,
                security_level=SecurityLevel.CRITICAL,
                source_type=SourceType.GITHUB_API,
                source_url="https://example.com/2"
            ),
            SecurityEvent(
                id="3",
                title="中级钓鱼",
                description="描述3",
                event_type=EventType.PHISHING,
                security_level=SecurityLevel.MEDIUM,
                source_type=SourceType.GITHUB_API,
                source_url="https://example.com/3"
            )
        ]
        
        for event in events:
            report.add_event(event)
        
        report.generate_statistics()
        
        assert report.statistics["total_events"] == 3
        assert report.statistics["critical_events"] == 1
        assert report.statistics["high_events"] == 1
        assert report.statistics["events_by_level"]["high"] == 1
        assert report.statistics["events_by_level"]["critical"] == 1
        assert report.statistics["events_by_level"]["medium"] == 1
        assert report.statistics["events_by_type"]["vulnerability"] == 1
        assert report.statistics["events_by_type"]["malware"] == 1
        assert report.statistics["events_by_type"]["phishing"] == 1
    
    def test_to_dict(self):
        """测试转换为字典"""
        report = SecurityReport(
            id="test_report",
            title="测试报告",
            summary="测试摘要",
            period_start=datetime.now() - timedelta(days=7),
            period_end=datetime.now()
        )
        
        event = SecurityEvent(
            id="1",
            title="测试事件",
            description="测试描述",
            event_type=EventType.VULNERABILITY,
            security_level=SecurityLevel.HIGH,
            source_type=SourceType.GITHUB_API,
            source_url="https://example.com"
        )
        
        report.add_event(event)
        report.generate_statistics()
        
        data = report.to_dict()
        
        assert data["id"] == "test_report"
        assert data["title"] == "测试报告"
        assert data["summary"] == "测试摘要"
        assert len(data["events"]) == 1
        assert "statistics" in data
        assert "recommendations" in data

if __name__ == "__main__":
    pytest.main([__file__])
