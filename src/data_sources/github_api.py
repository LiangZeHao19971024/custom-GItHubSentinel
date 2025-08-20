"""
GitHub API 数据源
"""
import aiohttp
import asyncio
from typing import List, Dict, Any, Optional
from datetime import datetime, timedelta
import logging
from .base import BaseDataSource
from ..core.models import SecurityEvent, SourceType, SecurityLevel, EventType

logger = logging.getLogger(__name__)

class GitHubAPISource(BaseDataSource):
    """GitHub API 数据源"""
    
    def __init__(self, config: Dict[str, Any]):
        super().__init__("github_api", config)
        self.token = config.get("token")
        self.api_base_url = "https://api.github.com"
        self.timeout = config.get("timeout", 30)
        self.rate_limit = config.get("rate_limit", 5000)
        
        if not self.token:
            logger.warning("GitHub API 令牌未配置，将使用匿名访问")
    
    def get_source_type(self) -> SourceType:
        return SourceType.GITHUB_API
    
    async def fetch_events(self) -> List[SecurityEvent]:
        """获取GitHub安全事件"""
        events = []
        
        # 获取安全公告
        security_advisories = await self._fetch_security_advisories()
        events.extend(security_advisories)
        
        # 获取趋势仓库中的安全问题
        trending_issues = await self._fetch_trending_security_issues()
        events.extend(trending_issues)
        
        # 获取依赖漏洞
        dependency_vulnerabilities = await self._fetch_dependency_vulnerabilities()
        events.extend(dependency_vulnerabilities)
        
        return events
    
    async def _fetch_security_advisories(self) -> List[SecurityEvent]:
        """获取安全公告"""
        events = []
        
        try:
            headers = self._get_headers()
            url = f"{self.api_base_url}/advisories"
            
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
                async with session.get(url, headers=headers) as response:
                    if response.status == 200:
                        data = await response.json()
                        
                        for advisory in data.get("data", {}).get("repository", {}).get("vulnerabilityAlerts", {}).get("nodes", []):
                            event = self._create_event(
                                title=advisory.get("securityVulnerability", {}).get("package", {}).get("name", "未知漏洞"),
                                description=advisory.get("securityVulnerability", {}).get("advisory", {}).get("summary", ""),
                                event_type=EventType.SECURITY_ADVISORY,
                                security_level=self._parse_severity(advisory.get("securityVulnerability", {}).get("severity", "MODERATE")),
                                source_url=advisory.get("securityVulnerability", {}).get("advisory", {}).get("url", ""),
                                repository=advisory.get("repository", {}).get("nameWithOwner", ""),
                                tags=["security-advisory", "github"],
                                metadata={
                                    "package": advisory.get("securityVulnerability", {}).get("package", {}).get("name"),
                                    "severity": advisory.get("securityVulnerability", {}).get("severity"),
                                    "vulnerable_version": advisory.get("securityVulnerability", {}).get("vulnerableVersionRange"),
                                }
                            )
                            events.append(event)
                    
                    else:
                        logger.error(f"获取安全公告失败: {response.status}")
                        
        except Exception as e:
            logger.error(f"获取安全公告时出错: {e}")
        
        return events
    
    async def _fetch_trending_security_issues(self) -> List[SecurityEvent]:
        """获取趋势仓库中的安全问题"""
        events = []
        
        try:
            headers = self._get_headers()
            
            # 获取趋势仓库
            trending_url = f"{self.api_base_url}/search/repositories"
            params = {
                "q": "created:>2024-01-01",
                "sort": "stars",
                "order": "desc",
                "per_page": 10
            }
            
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
                async with session.get(trending_url, headers=headers, params=params) as response:
                    if response.status == 200:
                        data = await response.json()
                        
                        for repo in data.get("items", []):
                            # 检查仓库中的安全问题
                            issues_url = f"{self.api_base_url}/repos/{repo['full_name']}/issues"
                            issue_params = {
                                "labels": "security",
                                "state": "open",
                                "per_page": 5
                            }
                            
                            async with session.get(issues_url, headers=headers, params=issue_params) as issues_response:
                                if issues_response.status == 200:
                                    issues_data = await issues_response.json()
                                    
                                    for issue in issues_data:
                                        event = self._create_event(
                                            title=issue.get("title", "安全问题"),
                                            description=issue.get("body", "")[:200] + "...",
                                            event_type=EventType.VULNERABILITY,
                                            security_level=SecurityLevel.MEDIUM,
                                            source_url=issue.get("html_url", ""),
                                            repository=repo["full_name"],
                                            author=issue.get("user", {}).get("login", ""),
                                            tags=["trending", "security-issue", "github"],
                                            metadata={
                                                "issue_number": issue.get("number"),
                                                "labels": [label["name"] for label in issue.get("labels", [])],
                                                "repo_stars": repo.get("stargazers_count", 0),
                                            }
                                        )
                                        events.append(event)
                    
                    else:
                        logger.error(f"获取趋势仓库失败: {response.status}")
                        
        except Exception as e:
            logger.error(f"获取趋势安全问题时出错: {e}")
        
        return events
    
    async def _fetch_dependency_vulnerabilities(self) -> List[SecurityEvent]:
        """获取依赖漏洞信息"""
        events = []
        
        try:
            headers = self._get_headers()
            
            # 搜索依赖相关的安全问题
            search_url = f"{self.api_base_url}/search/issues"
            params = {
                "q": "dependency vulnerability security",
                "sort": "updated",
                "order": "desc",
                "per_page": 20
            }
            
            async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=self.timeout)) as session:
                async with session.get(search_url, headers=headers, params=params) as response:
                    if response.status == 200:
                        data = await response.json()
                        
                        for issue in data.get("items", []):
                            event = self._create_event(
                                title=issue.get("title", "依赖漏洞"),
                                description=issue.get("body", "")[:200] + "...",
                                event_type=EventType.DEPENDENCY_ISSUE,
                                security_level=SecurityLevel.HIGH,
                                source_url=issue.get("html_url", ""),
                                repository=issue.get("repository", {}).get("full_name", ""),
                                author=issue.get("user", {}).get("login", ""),
                                tags=["dependency", "vulnerability", "github"],
                                metadata={
                                    "issue_number": issue.get("number"),
                                    "labels": [label["name"] for label in issue.get("labels", [])],
                                    "created_at": issue.get("created_at"),
                                }
                            )
                            events.append(event)
                    
                    else:
                        logger.error(f"获取依赖漏洞失败: {response.status}")
                        
        except Exception as e:
            logger.error(f"获取依赖漏洞时出错: {e}")
        
        return events
    
    def _get_headers(self) -> Dict[str, str]:
        """获取请求头"""
        headers = {
            "Accept": "application/vnd.github.v3+json",
            "User-Agent": "GitHubSentinel/1.0"
        }
        
        if self.token:
            headers["Authorization"] = f"token {self.token}"
        
        return headers
    
    def _parse_severity(self, severity: str) -> SecurityLevel:
        """解析严重程度"""
        severity_map = {
            "CRITICAL": SecurityLevel.CRITICAL,
            "HIGH": SecurityLevel.HIGH,
            "MODERATE": SecurityLevel.MEDIUM,
            "LOW": SecurityLevel.LOW,
        }
        return severity_map.get(severity.upper(), SecurityLevel.MEDIUM)
