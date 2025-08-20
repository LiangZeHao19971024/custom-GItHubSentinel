"""
Web 爬虫数据源
"""
import aiohttp
import asyncio
from typing import List, Dict, Any, Optional
from datetime import datetime
import logging
from bs4 import BeautifulSoup
import re
from .base import BaseDataSource
from ..core.models import SecurityEvent, SourceType, SecurityLevel, EventType

logger = logging.getLogger(__name__)

class WebScraperSource(BaseDataSource):
    """Web 爬虫数据源"""
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__("web_scraper", config)
        self.sites = config.get("sites", [])
        self.timeout = config.get("timeout", 30)
        self.user_agent = config.get("user_agent", "GitHubSentinel/1.0")
        self.max_pages = config.get("max_pages", 3)
        
    def get_source_type(self) -> SourceType:
        return SourceType.WEB_SCRAPING
    
    async def fetch_events(self) -> List[SecurityEvent]:
        """获取Web爬虫的安全事件"""
        events = []
        
        for site_url in self.sites:
            try:
                site_events = await self._scrape_site(site_url)
                events.extend(site_events)
            except Exception as e:
                logger.error(f"爬取网站 {site_url} 失败: {e}")
        
        return events
    
    async def _scrape_site(self, site_url: str) -> List[SecurityEvent]:
        """爬取单个网站"""
        events = []
        
        try:
            headers = {
                "User-Agent": self.user_agent,
                "Accept": "text/html,application/xhtml+xml,application/xml;q=0.9,*/*;q=0.8",
                "Accept-Language": "en-US,en;q=0.5",
                "Accept-Encoding": "gzip, deflate",
                "Connection": "keep-alive",
            }
            
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
                async with session.get(site_url, headers=headers) as response:
                    if response.status == 200:
                        content = await response.text()
                        site_events = self._parse_html_content(content, site_url)
                        events.extend(site_events)
                    else:
                        logger.error(f"爬取网站失败: {response.status}")
                        
        except Exception as e:
            logger.error(f"爬取网站时出错: {e}")
        
        return events
    
    def _parse_html_content(self, content: str, site_url: str) -> List[SecurityEvent]:
        """解析HTML内容"""
        events = []
        
        try:
            soup = BeautifulSoup(content, 'html.parser')
            
            # 根据不同的网站使用不同的解析策略
            if "github.com" in site_url:
                events.extend(self._parse_github_page(soup, site_url))
            elif "security" in site_url:
                events.extend(self._parse_security_page(soup, site_url))
            else:
                events.extend(self._parse_generic_page(soup, site_url))
                
        except Exception as e:
            logger.error(f"解析HTML内容失败: {e}")
        
        return events
    
    def _parse_github_page(self, soup: BeautifulSoup, site_url: str) -> List[SecurityEvent]:
        """解析GitHub页面"""
        events = []
        
        # 查找仓库卡片
        repo_cards = soup.find_all('article', class_=re.compile(r'repo|repository'))
        
        for card in repo_cards:
            try:
                # 提取仓库信息
                title_elem = card.find('h3') or card.find('h2') or card.find('a')
                if not title_elem:
                    continue
                
                title = title_elem.get_text(strip=True)
                link_elem = card.find('a', href=True)
                link = link_elem['href'] if link_elem else ""
                
                # 检查是否包含安全相关关键词
                if self._is_security_related(title, ""):
                    description = self._extract_description(card)
                    
                    event = self._create_event(
                        title=title,
                        description=description,
                        event_type=self._classify_event_type(title),
                        security_level=self._classify_security_level(title, description),
                        source_url=f"https://github.com{link}" if link.startswith('/') else link,
                        repository=title,
                        tags=["github", "trending", "security"],
                        metadata={
                            "site_url": site_url,
                            "source": "web_scraping",
                        }
                    )
                    events.append(event)
                    
            except Exception as e:
                logger.error(f"解析GitHub卡片时出错: {e}")
        
        return events
    
    def _parse_security_page(self, soup: BeautifulSoup, site_url: str) -> List[SecurityEvent]:
        """解析安全相关页面"""
        events = []
        
        # 查找文章或新闻条目
        articles = soup.find_all(['article', 'div'], class_=re.compile(r'article|post|news|entry'))
        
        for article in articles:
            try:
                # 提取标题
                title_elem = article.find(['h1', 'h2', 'h3', 'h4'])
                if not title_elem:
                    continue
                
                title = title_elem.get_text(strip=True)
                
                # 检查是否包含安全相关关键词
                if self._is_security_related(title, ""):
                    description = self._extract_description(article)
                    link = self._extract_link(article)
                    
                    event = self._create_event(
                        title=title,
                        description=description,
                        event_type=self._classify_event_type(title),
                        security_level=self._classify_security_level(title, description),
                        source_url=link if link.startswith('http') else f"{site_url}{link}",
                        tags=["security", "news"],
                        metadata={
                            "site_url": site_url,
                            "source": "web_scraping",
                        }
                    )
                    events.append(event)
                    
            except Exception as e:
                logger.error(f"解析安全文章时出错: {e}")
        
        return events
    
    def _parse_generic_page(self, soup: BeautifulSoup, site_url: str) -> List[SecurityEvent]:
        """解析通用页面"""
        events = []
        
        # 查找所有链接
        links = soup.find_all('a', href=True)
        
        for link in links:
            try:
                title = link.get_text(strip=True)
                
                # 检查是否包含安全相关关键词
                if self._is_security_related(title, ""):
                    href = link['href']
                    full_url = href if href.startswith('http') else f"{site_url}{href}"
                    
                    event = self._create_event(
                        title=title,
                        description=f"从 {site_url} 发现的安全相关信息",
                        event_type=self._classify_event_type(title),
                        security_level=SecurityLevel.LOW,
                        source_url=full_url,
                        tags=["web", "security"],
                        metadata={
                            "site_url": site_url,
                            "source": "web_scraping",
                        }
                    )
                    events.append(event)
                    
            except Exception as e:
                logger.error(f"解析通用链接时出错: {e}")
        
        return events
    
    def _extract_description(self, element) -> str:
        """提取描述信息"""
        # 查找段落文本
        paragraphs = element.find_all('p')
        if paragraphs:
            return paragraphs[0].get_text(strip=True)[:200]
        
        # 查找其他可能的描述元素
        desc_elem = element.find(['div', 'span'], class_=re.compile(r'desc|summary|excerpt'))
        if desc_elem:
            return desc_elem.get_text(strip=True)[:200]
        
        return ""
    
    def _extract_link(self, element) -> str:
        """提取链接"""
        link_elem = element.find('a', href=True)
        if link_elem:
            return link_elem['href']
        return ""
    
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
