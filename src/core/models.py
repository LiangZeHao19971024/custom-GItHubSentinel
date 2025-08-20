"""
GitHubSentinel 核心数据模型
"""
from datetime import datetime
from typing import Dict, List, Optional, Any
from dataclasses import dataclass, field
from enum import Enum
import json

class SecurityLevel(Enum):
    """安全级别枚举"""
    LOW = "low"
    MEDIUM = "medium"
    HIGH = "high"
    CRITICAL = "critical"

class EventType(Enum):
    """事件类型枚举"""
    VULNERABILITY = "vulnerability"
    SECURITY_ADVISORY = "security_advisory"
    MALWARE = "malware"
    PHISHING = "phishing"
    DATA_BREACH = "data_breach"
    CODE_INJECTION = "code_injection"
    DEPENDENCY_ISSUE = "dependency_issue"
    OTHER = "other"

class SourceType(Enum):
    """数据源类型枚举"""
    GITHUB_API = "github_api"
    RSS_FEED = "rss_feed"
    WEB_SCRAPING = "web_scraping"
    MANUAL = "manual"

@dataclass
class SecurityEvent:
    """安全事件数据模型"""
    id: str
    title: str
    description: str
    event_type: EventType
    security_level: SecurityLevel
    source_type: SourceType
    source_url: str
    repository: Optional[str] = None
    author: Optional[str] = None
    tags: List[str] = field(default_factory=list)
    metadata: Dict[str, Any] = field(default_factory=dict)
    created_at: datetime = field(default_factory=datetime.now)
    updated_at: datetime = field(default_factory=datetime.now)
    
    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            "id": self.id,
            "title": self.title,
            "description": self.description,
            "event_type": self.event_type.value,
            "security_level": self.security_level.value,
            "source_type": self.source_type.value,
            "source_url": self.source_url,
            "repository": self.repository,
            "author": self.author,
            "tags": self.tags,
            "metadata": self.metadata,
            "created_at": self.created_at.isoformat(),
            "updated_at": self.updated_at.isoformat(),
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'SecurityEvent':
        """从字典创建实例"""
        return cls(
            id=data["id"],
            title=data["title"],
            description=data["description"],
            event_type=EventType(data["event_type"]),
            security_level=SecurityLevel(data["security_level"]),
            source_type=SourceType(data["source_type"]),
            source_url=data["source_url"],
            repository=data.get("repository"),
            author=data.get("author"),
            tags=data.get("tags", []),
            metadata=data.get("metadata", {}),
            created_at=datetime.fromisoformat(data["created_at"]),
            updated_at=datetime.fromisoformat(data["updated_at"]),
        )

@dataclass
class SecurityReport:
    """安全报告数据模型"""
    id: str
    title: str
    summary: str
    period_start: datetime
    period_end: datetime
    events: List[SecurityEvent] = field(default_factory=list)
    statistics: Dict[str, Any] = field(default_factory=dict)
    recommendations: List[str] = field(default_factory=list)
    generated_at: datetime = field(default_factory=datetime.now)
    
    def add_event(self, event: SecurityEvent):
        """添加安全事件"""
        self.events.append(event)
    
    def generate_statistics(self):
        """生成统计信息"""
        total_events = len(self.events)
        events_by_level = {}
        events_by_type = {}
        
        for event in self.events:
            # 按安全级别统计
            level = event.security_level.value
            events_by_level[level] = events_by_level.get(level, 0) + 1
            
            # 按事件类型统计
            event_type = event.event_type.value
            events_by_type[event_type] = events_by_type.get(event_type, 0) + 1
        
        self.statistics = {
            "total_events": total_events,
            "events_by_level": events_by_level,
            "events_by_type": events_by_type,
            "critical_events": events_by_level.get("critical", 0),
            "high_events": events_by_level.get("high", 0),
        }
    
    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            "id": self.id,
            "title": self.title,
            "summary": self.summary,
            "period_start": self.period_start.isoformat(),
            "period_end": self.period_end.isoformat(),
            "events": [event.to_dict() for event in self.events],
            "statistics": self.statistics,
            "recommendations": self.recommendations,
            "generated_at": self.generated_at.isoformat(),
        }
    
    @classmethod
    def from_dict(cls, data: Dict[str, Any]) -> 'SecurityReport':
        """从字典创建实例"""
        return cls(
            id=data["id"],
            title=data["title"],
            summary=data["summary"],
            period_start=datetime.fromisoformat(data["period_start"]),
            period_end=datetime.fromisoformat(data["period_end"]),
            events=[SecurityEvent.from_dict(event_data) for event_data in data.get("events", [])],
            statistics=data.get("statistics", {}),
            recommendations=data.get("recommendations", []),
            generated_at=datetime.fromisoformat(data["generated_at"]),
        )

@dataclass
class MonitoringStatus:
    """监控状态数据模型"""
    source_name: str
    is_active: bool
    last_check: datetime
    events_count: int
    error_count: int
    last_error: Optional[str] = None
    config: Dict[str, Any] = field(default_factory=dict)
    
    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            "source_name": self.source_name,
            "is_active": self.is_active,
            "last_check": self.last_check.isoformat(),
            "events_count": self.events_count,
            "error_count": self.error_count,
            "last_error": self.last_error,
            "config": self.config,
        }

@dataclass
class Alert:
    """告警数据模型"""
    id: str
    title: str
    message: str
    level: SecurityLevel
    source: str
    event_id: Optional[str] = None
    created_at: datetime = field(default_factory=datetime.now)
    is_acknowledged: bool = False
    acknowledged_at: Optional[datetime] = None
    acknowledged_by: Optional[str] = None
    
    def acknowledge(self, user: str):
        """确认告警"""
        self.is_acknowledged = True
        self.acknowledged_at = datetime.now()
        self.acknowledged_by = user
    
    def to_dict(self) -> Dict[str, Any]:
        """转换为字典格式"""
        return {
            "id": self.id,
            "title": self.title,
            "message": self.message,
            "level": self.level.value,
            "source": self.source,
            "event_id": self.event_id,
            "created_at": self.created_at.isoformat(),
            "is_acknowledged": self.is_acknowledged,
            "acknowledged_at": self.acknowledged_at.isoformat() if self.acknowledged_at else None,
            "acknowledged_by": self.acknowledged_by,
        }
