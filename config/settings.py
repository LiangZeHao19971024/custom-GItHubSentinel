"""
GitHubSentinel 配置文件
"""
import os
from pathlib import Path
from typing import Dict, List, Optional
from dataclasses import dataclass
from dotenv import load_dotenv

# 加载环境变量
load_dotenv()

# 项目根目录
BASE_DIR = Path(__file__).parent.parent

@dataclass
class DatabaseConfig:
    """数据库配置"""
    url: str = os.getenv("DATABASE_URL", "sqlite:///data/github_sentinel.db")
    echo: bool = os.getenv("DATABASE_ECHO", "false").lower() == "true"

@dataclass
class GitHubConfig:
    """GitHub API 配置"""
    token: Optional[str] = os.getenv("GITHUB_TOKEN")
    api_base_url: str = "https://api.github.com"
    rate_limit: int = int(os.getenv("GITHUB_RATE_LIMIT", "5000"))
    timeout: int = int(os.getenv("GITHUB_TIMEOUT", "30"))

@dataclass
class LoggingConfig:
    """日志配置"""
    level: str = os.getenv("LOG_LEVEL", "INFO")
    format: str = "%(asctime)s - %(name)s - %(levelname)s - %(message)s"
    file: str = str(BASE_DIR / "logs" / "github_sentinel.log")
    max_size: int = 10 * 1024 * 1024  # 10MB
    backup_count: int = 5

@dataclass
class MonitoringConfig:
    """监控配置"""
    interval: int = int(os.getenv("MONITOR_INTERVAL", "300"))  # 5分钟
    enabled_sources: List[str] = os.getenv("ENABLED_SOURCES", "github,rss,web").split(",")
    alert_threshold: int = int(os.getenv("ALERT_THRESHOLD", "10"))

@dataclass
class ReportConfig:
    """报告配置"""
    interval: int = int(os.getenv("REPORT_INTERVAL", "3600"))  # 1小时
    output_dir: str = str(BASE_DIR / "data" / "reports")
    formats: List[str] = ["html", "pdf", "json"]
    template_dir: str = str(BASE_DIR / "src" / "reports" / "templates")

@dataclass
class WebConfig:
    """Web界面配置"""
    host: str = os.getenv("WEB_HOST", "0.0.0.0")
    port: int = int(os.getenv("WEB_PORT", "7860"))
    debug: bool = os.getenv("WEB_DEBUG", "false").lower() == "true"
    title: str = "GitHubSentinel v1.0"
    theme: str = "default"

@dataclass
class DaemonConfig:
    """后台服务配置"""
    pid_file: str = str(BASE_DIR / "logs" / "daemon.pid")
    log_file: str = str(BASE_DIR / "logs" / "daemon.log")
    auto_restart: bool = True
    max_restarts: int = 3

class Settings:
    """全局配置类"""
    
    def __init__(self):
        self.database = DatabaseConfig()
        self.github = GitHubConfig()
        self.logging = LoggingConfig()
        self.monitoring = MonitoringConfig()
        self.report = ReportConfig()
        self.web = WebConfig()
        self.daemon = DaemonConfig()
        
        # 确保必要的目录存在
        self._ensure_directories()
    
    def _ensure_directories(self):
        """确保必要的目录存在"""
        directories = [
            BASE_DIR / "data",
            BASE_DIR / "data" / "reports",
            BASE_DIR / "logs",
            BASE_DIR / "config",
        ]
        
        for directory in directories:
            directory.mkdir(parents=True, exist_ok=True)
    
    def get_data_sources_config(self) -> Dict[str, Dict]:
        """获取数据源配置"""
        return {
            "github": {
                "enabled": "github" in self.monitoring.enabled_sources,
                "token": self.github.token,
                "rate_limit": self.github.rate_limit,
                "timeout": self.github.timeout,
            },
            "rss": {
                "enabled": "rss" in self.monitoring.enabled_sources,
                "feeds": [
                    "https://github.blog/feed/",
                    "https://security.github.com/feed/",
                    "https://github.com/security/advisories.atom",
                ],
                "timeout": 30,
            },
            "web": {
                "enabled": "web" in self.monitoring.enabled_sources,
                "sites": [
                    "https://github.com/trending",
                    "https://github.com/explore",
                ],
                "timeout": 30,
                "user_agent": "GitHubSentinel/1.0",
            },
        }
    
    def to_dict(self) -> Dict:
        """转换为字典格式"""
        return {
            "database": self.database.__dict__,
            "github": self.github.__dict__,
            "logging": self.logging.__dict__,
            "monitoring": self.monitoring.__dict__,
            "report": self.report.__dict__,
            "web": self.web.__dict__,
            "daemon": self.daemon.__dict__,
        }

# 全局配置实例
settings = Settings()
