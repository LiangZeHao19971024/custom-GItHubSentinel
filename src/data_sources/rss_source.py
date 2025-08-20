"""
RSS 数据源
"""
import aiohttp
import asyncio
from typing import List, Dict, Any, Optional
from datetime import datetime
import logging
import xml.etree.ElementTree as ET
from .base import BaseDataSource
from ..core.models import SecurityEvent, SourceType, SecurityLevel, EventType

logger = logging.getLogger(__name__)

class RSSSource(BaseDataSource):
    """RSS 数据源"""
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__("rss_source", config)
        self.feeds = config.get("feeds", [])
        self.timeout = config.get("timeout", 30)
        
    def get_source_type(self) -> SourceType:
        return SourceType.RSS_FEED
    
    async def fetch_events(self) -> List[SecurityEvent]:
        """获取RSS源的安全事件"""
        events = []
        
        for feed_url in self.feeds:
            try:
                feed_events = await self._fetch_feed(feed_url)
                events.extend(feed_events)
            except Exception as e:
                logger.error(f"获取RSS源 {feed_url} 失败: {e}")
        
        return events
    
    async def _fetch_feed(self, feed_url: str) -> List[SecurityEvent]:
        """获取单个RSS源"""
        events = []
        
        try:
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
                async with session.get(feed_url) as response:
                    if response.status == 200:
                        content = await response.text()
                        feed_events = self._parse_rss_content(content, feed_url)
                        events.extend(feed_events)
                    else:
                        logger.error(f"获取RSS源失败: {response.status}")
                        
        except Exception as e:
            logger.error(f"获取RSS源时出错: {e}")
        
        return events
    
    def _parse_rss_content(self, content: str, feed_url: str) -> List[SecurityEvent]:
        """解析RSS内容"""
        events = []
        
        try:
            root = ET.fromstring(content)
            
            # 处理RSS格式
            if root.tag.endswith('rss'):
                events.extend(self._parse_rss_format(root, feed_url))
            # 处理Atom格式
            elif root.tag.endswith('feed'):
                events.extend(self._parse_atom_format(root, feed_url))
            else:
                logger.warning(f"未知的RSS格式: {root.tag}")
                
        except ET.ParseError as e:
            logger.error(f"解析RSS内容失败: {e}")
        except Exception as e:
            logger.error(f"处理RSS内容时出错: {e}")
        
        return events
    
    def _parse_rss_format(self, root: ET.Element, feed_url: str) -> List[SecurityEvent]:
        """解析RSS格式"""
        events = []
        
        for item in root.findall('.//item'):
            try:
                title = item.find('title')
                description = item.find('description')
                link = item.find('link')
                pub_date = item.find('pubDate')
                
                if title is not None and title.text:
                    # 检查是否包含安全相关关键词
                    if self._is_security_related(title.text, description.text if description is not None else ""):
                        event = self._create_event(
                            title=title.text.strip(),
                            description=description.text.strip() if description is not None else "",
                            event_type=self._classify_event_type(title.text),
                            security_level=self._classify_security_level(title.text, description.text if description is not None else ""),
                            source_url=link.text if link is not None else feed_url,
                            tags=["rss", "security"],
                            metadata={
                                "feed_url": feed_url,
                                "published_date": pub_date.text if pub_date is not None else "",
                                "source": "rss",
                            }
                        )
                        events.append(event)
                        
            except Exception as e:
                logger.error(f"解析RSS项目时出错: {e}")
        
        return events
    
    def _parse_atom_format(self, root: ET.Element, feed_url: str) -> List[SecurityEvent]:
        """解析Atom格式"""
        events = []
        
        for entry in root.findall('.//{http://www.w3.org/2005/Atom}entry'):
            try:
                title = entry.find('{http://www.w3.org/2005/Atom}title')
                content = entry.find('{http://www.w3.org/2005/Atom}content')
                link = entry.find('{http://www.w3.org/2005/Atom}link')
                published = entry.find('{http://www.w3.org/2005/Atom}published')
                
                if title is not None and title.text:
                    # 检查是否包含安全相关关键词
                    if self._is_security_related(title.text, content.text if content is not None else ""):
                        event = self._create_event(
                            title=title.text.strip(),
                            description=content.text.strip() if content is not None else "",
                            event_type=self._classify_event_type(title.text),
                            security_level=self._classify_security_level(title.text, content.text if content is not None else ""),
                            source_url=link.get('href') if link is not None else feed_url,
                            tags=["atom", "security"],
                            metadata={
                                "feed_url": feed_url,
                                "published_date": published.text if published is not None else "",
                                "source": "atom",
                            }
                        )
                        events.append(event)
                        
            except Exception as e:
                logger.error(f"解析Atom项目时出错: {e}")
        
        return events
    
    def _is_security_related(self, title: str, description: str) -> bool:
        """检查是否与安全相关"""
        security_keywords = [
            "security", "vulnerability", "exploit", "malware", "phishing",
            "breach", "hack", "attack", "threat", "risk", "cve", "zero-day",
            "安全", "漏洞", "攻击", "威胁", "风险", "恶意软件", "钓鱼"
        ]
        
        text = (title + " " + description).lower()
        return any(keyword in text for keyword in security_keywords)
    
    def _classify_event_type(self, title: str) -> EventType:
        """分类事件类型"""
        title_lower = title.lower()
        
        if any(keyword in title_lower for keyword in ["vulnerability", "cve", "漏洞"]):
            return EventType.VULNERABILITY
        elif any(keyword in title_lower for keyword in ["malware", "virus", "恶意软件"]):
            return EventType.MALWARE
        elif any(keyword in title_lower for keyword in ["phishing", "钓鱼"]):
            return EventType.PHISHING
        elif any(keyword in title_lower for keyword in ["breach", "leak", "泄露"]):
            return EventType.DATA_BREACH
        elif any(keyword in title_lower for keyword in ["injection", "注入"]):
            return EventType.CODE_INJECTION
        elif any(keyword in title_lower for keyword in ["dependency", "依赖"]):
            return EventType.DEPENDENCY_ISSUE
        else:
            return EventType.OTHER
    
    def _classify_security_level(self, title: str, description: str) -> SecurityLevel:
        """分类安全级别"""
        text = (title + " " + description).lower()
        
        critical_keywords = ["critical", "zero-day", "紧急", "零日"]
        high_keywords = ["high", "severe", "严重", "高危"]
        medium_keywords = ["medium", "moderate", "中等", "中危"]
        
        if any(keyword in text for keyword in critical_keywords):
            return SecurityLevel.CRITICAL
        elif any(keyword in text for keyword in high_keywords):
            return SecurityLevel.HIGH
        elif any(keyword in text for keyword in medium_keywords):
            return SecurityLevel.MEDIUM
        else:
            return SecurityLevel.LOW
