"""
数据源基类定义
"""
from abc import ABC, abstractmethod
from typing import List, Dict, Any, Optional
from datetime import datetime
import logging
import asyncio
import aiohttp
from ..core.models import SecurityEvent, SourceType, SecurityLevel, EventType

logger = logging.getLogger(__name__)

class BaseDataSource(ABC):
    """数据源基类"""
    
    def __init__(self, name: str, config: Dict[str, Any]):
        self.name = name
        self.config = config
        self.is_enabled = config.get("enabled", True)
        self.last_check = datetime.now()
        self.events_count = 0
        self.error_count = 0
        self.last_error = None
        
    @abstractmethod
    async def fetch_events(self) -> List[SecurityEvent]:
        """获取安全事件"""
        pass
    
    @abstractmethod
    def get_source_type(self) -> SourceType:
        """获取数据源类型"""
        pass
    
    async def execute(self) -> List[SecurityEvent]:
        """执行数据获取"""
        if not self.is_enabled:
            logger.info(f"数据源 {self.name} 已禁用")
            return []
        
        try:
            logger.info(f"开始从数据源 {self.name} 获取数据")
            events = await self.fetch_events()
            self.events_count += len(events)
            self.last_check = datetime.now()
            self.last_error = None
            logger.info(f"从数据源 {self.name} 获取到 {len(events)} 个事件")
            return events
            
        except Exception as e:
            self.error_count += 1
            self.last_error = str(e)
            logger.error(f"从数据源 {self.name} 获取数据时出错: {e}")
            return []
    
    def get_status(self) -> Dict[str, Any]:
        """获取数据源状态"""
        return {
            "name": self.name,
            "enabled": self.is_enabled,
            "last_check": self.last_check.isoformat(),
            "events_count": self.events_count,
            "error_count": self.error_count,
            "last_error": self.last_error,
            "source_type": self.get_source_type().value,
        }
    
    def _create_event(
        self,
        title: str,
        description: str,
        event_type: EventType,
        security_level: SecurityLevel,
        source_url: str,
        repository: Optional[str] = None,
        author: Optional[str] = None,
        tags: Optional[List[str]] = None,
        metadata: Optional[Dict[str, Any]] = None,
    ) -> SecurityEvent:
        """创建安全事件"""
        return SecurityEvent(
            id=f"{self.name}_{datetime.now().timestamp()}",
            title=title,
            description=description,
            event_type=event_type,
            security_level=security_level,
            source_type=self.get_source_type(),
            source_url=source_url,
            repository=repository,
            author=author,
            tags=tags or [],
            metadata=metadata or {},
        )

class DataSourceManager:
    """数据源管理器"""
    
    def __init__(self):
        self.sources: Dict[str, BaseDataSource] = {}
    
    def register_source(self, source: BaseDataSource):
        """注册数据源"""
        self.sources[source.name] = source
        logger.info(f"注册数据源: {source.name}")
    
    def get_source(self, name: str) -> Optional[BaseDataSource]:
        """获取数据源"""
        return self.sources.get(name)
    
    def get_all_sources(self) -> Dict[str, BaseDataSource]:
        """获取所有数据源"""
        return self.sources.copy()
    
    def get_enabled_sources(self) -> Dict[str, BaseDataSource]:
        """获取启用的数据源"""
        return {name: source for name, source in self.sources.items() if source.is_enabled}
    
    async def fetch_all_events(self) -> List[SecurityEvent]:
        """从所有启用的数据源获取事件"""
        all_events = []
        enabled_sources = self.get_enabled_sources()
        
        # 并发获取所有数据源的事件
        tasks = [source.execute() for source in enabled_sources.values()]
        results = await asyncio.gather(*tasks, return_exceptions=True)
        
        for i, result in enumerate(results):
            source_name = list(enabled_sources.keys())[i]
            if isinstance(result, Exception):
                logger.error(f"数据源 {source_name} 执行失败: {result}")
            else:
                all_events.extend(result)
        
        logger.info(f"总共获取到 {len(all_events)} 个安全事件")
        return all_events
    
    def get_all_status(self) -> Dict[str, Dict[str, Any]]:
        """获取所有数据源状态"""
        return {name: source.get_status() for name, source in self.sources.items()}
