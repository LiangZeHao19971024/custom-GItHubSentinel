"""
数据源单元测试
"""
import pytest
import asyncio
from unittest.mock import Mock, patch, AsyncMock
from datetime import datetime

from src.core.models import SecurityEvent, SecurityLevel, EventType, SourceType
from src.data_sources.base import BaseDataSource, DataSourceManager
from src.data_sources.github_api import GitHubAPISource
from src.data_sources.rss_source import RSSSource
from src.data_sources.web_scraper import WebScraperSource

class TestBaseDataSource:
    """测试数据源基类"""
    
    def test_base_data_source_initialization(self):
        """测试数据源初始化"""
        config = {"enabled": True, "timeout": 30}
        
        # 创建模拟数据源
        class MockDataSource(BaseDataSource):
            async def fetch_events(self):
                return []
            
            def get_source_type(self):
                return SourceType.GITHUB_API
        
        source = MockDataSource("test_source", config)
        
        assert source.name == "test_source"
        assert source.config == config
        assert source.is_enabled is True
        assert source.events_count == 0
        assert source.error_count == 0
        assert source.last_error is None
    
    def test_base_data_source_disabled(self):
        """测试禁用状态的数据源"""
        config = {"enabled": False}
        
        class MockDataSource(BaseDataSource):
            async def fetch_events(self):
                return [Mock()]
            
            def get_source_type(self):
                return SourceType.GITHUB_API
        
        source = MockDataSource("test_source", config)
        
        # 执行数据获取
        events = asyncio.run(source.execute())
        assert events == []
    
    def test_base_data_source_error_handling(self):
        """测试错误处理"""
        config = {"enabled": True}
        
        class MockDataSource(BaseDataSource):
            async def fetch_events(self):
                raise Exception("测试错误")
            
            def get_source_type(self):
                return SourceType.GITHUB_API
        
        source = MockDataSource("test_source", config)
        
        # 执行数据获取
        events = asyncio.run(source.execute())
        assert events == []
        assert source.error_count == 1
        assert source.last_error == "测试错误"
    
    def test_create_event(self):
        """测试创建事件"""
        config = {"enabled": True}
        
        class MockDataSource(BaseDataSource):
            async def fetch_events(self):
                return []
            
            def get_source_type(self):
                return SourceType.GITHUB_API
        
        source = MockDataSource("test_source", config)
        
        event = source._create_event(
            title="测试事件",
            description="测试描述",
            event_type=EventType.VULNERABILITY,
            security_level=SecurityLevel.HIGH,
            source_url="https://example.com",
            repository="test/repo",
            author="test_user",
            tags=["test"],
            metadata={"key": "value"}
        )
        
        assert isinstance(event, SecurityEvent)
        assert event.title == "测试事件"
        assert event.description == "测试描述"
        assert event.event_type == EventType.VULNERABILITY
        assert event.security_level == SecurityLevel.HIGH
        assert event.source_url == "https://example.com"
        assert event.repository == "test/repo"
        assert event.author == "test_user"
        assert event.tags == ["test"]
        assert event.metadata == {"key": "value"}

class TestDataSourceManager:
    """测试数据源管理器"""
    
    def test_register_source(self):
        """测试注册数据源"""
        manager = DataSourceManager()
        
        # 创建模拟数据源
        class MockDataSource(BaseDataSource):
            async def fetch_events(self):
                return []
            
            def get_source_type(self):
                return SourceType.GITHUB_API
        
        source = MockDataSource("test_source", {"enabled": True})
        manager.register_source(source)
        
        assert "test_source" in manager.sources
        assert manager.sources["test_source"] == source
    
    def test_get_enabled_sources(self):
        """测试获取启用的数据源"""
        manager = DataSourceManager()
        
        class MockDataSource(BaseDataSource):
            async def fetch_events(self):
                return []
            
            def get_source_type(self):
                return SourceType.GITHUB_API
        
        # 创建启用和禁用的数据源
        enabled_source = MockDataSource("enabled", {"enabled": True})
        disabled_source = MockDataSource("disabled", {"enabled": False})
        
        manager.register_source(enabled_source)
        manager.register_source(disabled_source)
        
        enabled_sources = manager.get_enabled_sources()
        assert "enabled" in enabled_sources
        assert "disabled" not in enabled_sources
    
    @pytest.mark.asyncio
    async def test_fetch_all_events(self):
        """测试获取所有事件"""
        manager = DataSourceManager()
        
        class MockDataSource(BaseDataSource):
            def __init__(self, name, config, events):
                super().__init__(name, config)
                self.events = events
            
            async def fetch_events(self):
                return self.events
            
            def get_source_type(self):
                return SourceType.GITHUB_API
        
        # 创建测试事件
        event1 = SecurityEvent(
            id="1",
            title="事件1",
            description="描述1",
            event_type=EventType.VULNERABILITY,
            security_level=SecurityLevel.HIGH,
            source_type=SourceType.GITHUB_API,
            source_url="https://example.com/1"
        )
        
        event2 = SecurityEvent(
            id="2",
            title="事件2",
            description="描述2",
            event_type=EventType.MALWARE,
            security_level=SecurityLevel.MEDIUM,
            source_type=SourceType.GITHUB_API,
            source_url="https://example.com/2"
        )
        
        source1 = MockDataSource("source1", {"enabled": True}, [event1])
        source2 = MockDataSource("source2", {"enabled": True}, [event2])
        
        manager.register_source(source1)
        manager.register_source(source2)
        
        events = await manager.fetch_all_events()
        assert len(events) == 2
        assert events[0].title == "事件1"
        assert events[1].title == "事件2"

class TestGitHubAPISource:
    """测试GitHub API数据源"""
    
    def test_github_api_source_initialization(self):
        """测试GitHub API数据源初始化"""
        config = {
            "enabled": True,
            "token": "test_token",
            "timeout": 30,
            "rate_limit": 5000
        }
        
        source = GitHubAPISource(config)
        
        assert source.name == "github_api"
        assert source.token == "test_token"
        assert source.timeout == 30
        assert source.rate_limit == 5000
        assert source.get_source_type() == SourceType.GITHUB_API
    
    def test_parse_severity(self):
        """测试严重程度解析"""
        config = {"enabled": True}
        source = GitHubAPISource(config)
        
        assert source._parse_severity("CRITICAL") == SecurityLevel.CRITICAL
        assert source._parse_severity("HIGH") == SecurityLevel.HIGH
        assert source._parse_severity("MODERATE") == SecurityLevel.MEDIUM
        assert source._parse_severity("LOW") == SecurityLevel.LOW
        assert source._parse_severity("UNKNOWN") == SecurityLevel.MEDIUM
    
    def test_get_headers(self):
        """测试获取请求头"""
        config = {"enabled": True, "token": "test_token"}
        source = GitHubAPISource(config)
        
        headers = source._get_headers()
        assert "Accept" in headers
        assert "User-Agent" in headers
        assert headers["Authorization"] == "token test_token"
    
    def test_get_headers_no_token(self):
        """测试无令牌的请求头"""
        config = {"enabled": True}
        source = GitHubAPISource(config)
        
        headers = source._get_headers()
        assert "Authorization" not in headers

class TestRSSSource:
    """测试RSS数据源"""
    
    def test_rss_source_initialization(self):
        """测试RSS数据源初始化"""
        config = {
            "enabled": True,
            "feeds": ["https://example.com/feed1", "https://example.com/feed2"],
            "timeout": 30
        }
        
        source = RSSSource(config)
        
        assert source.name == "rss_source"
        assert source.feeds == ["https://example.com/feed1", "https://example.com/feed2"]
        assert source.timeout == 30
        assert source.get_source_type() == SourceType.RSS_FEED
    
    def test_is_security_related(self):
        """测试安全相关判断"""
        config = {"enabled": True}
        source = RSSSource(config)
        
        assert source._is_security_related("Security vulnerability found", "description") is True
        assert source._is_security_related("Malware detected", "description") is True
        assert source._is_security_related("Regular news", "description") is False
    
    def test_classify_event_type(self):
        """测试事件类型分类"""
        config = {"enabled": True}
        source = RSSSource(config)
        
        assert source._classify_event_type("vulnerability found") == EventType.VULNERABILITY
        assert source._classify_event_type("malware attack") == EventType.MALWARE
        assert source._classify_event_type("phishing attempt") == EventType.PHISHING
        assert source._classify_event_type("data breach") == EventType.DATA_BREACH
        assert source._classify_event_type("regular news") == EventType.OTHER
    
    def test_classify_security_level(self):
        """测试安全级别分类"""
        config = {"enabled": True}
        source = RSSSource(config)
        
        assert source._classify_security_level("critical vulnerability", "description") == SecurityLevel.CRITICAL
        assert source._classify_security_level("high risk", "description") == SecurityLevel.HIGH
        assert source._classify_security_level("medium threat", "description") == SecurityLevel.MEDIUM
        assert source._classify_security_level("low priority", "description") == SecurityLevel.LOW

class TestWebScraperSource:
    """测试Web爬虫数据源"""
    
    def test_web_scraper_initialization(self):
        """测试Web爬虫数据源初始化"""
        config = {
            "enabled": True,
            "sites": ["https://github.com", "https://security.com"],
            "timeout": 30,
            "user_agent": "TestBot/1.0"
        }
        
        source = WebScraperSource(config)
        
        assert source.name == "web_scraper"
        assert source.sites == ["https://github.com", "https://security.com"]
        assert source.timeout == 30
        assert source.user_agent == "TestBot/1.0"
        assert source.get_source_type() == SourceType.WEB_SCRAPING
    
    def test_is_security_related(self):
        """测试安全相关判断"""
        config = {"enabled": True}
        source = WebScraperSource(config)
        
        assert source._is_security_related("Security vulnerability", "description") is True
        assert source._is_security_related("Malware found", "description") is True
        assert source._is_security_related("Regular update", "description") is False
    
    def test_classify_event_type(self):
        """测试事件类型分类"""
        config = {"enabled": True}
        source = WebScraperSource(config)
        
        assert source._classify_event_type("vulnerability report") == EventType.VULNERABILITY
        assert source._classify_event_type("malware detection") == EventType.MALWARE
        assert source._classify_event_type("phishing campaign") == EventType.PHISHING
        assert source._classify_event_type("data leak") == EventType.DATA_BREACH
        assert source._classify_event_type("dependency issue") == EventType.DEPENDENCY_ISSUE
        assert source._classify_event_type("regular news") == EventType.OTHER

if __name__ == "__main__":
    pytest.main([__file__])
