"""
GitHubSentinel 后台监控服务
"""
import asyncio
import signal
import sys
import os
import time
import schedule
import threading
from datetime import datetime, timedelta
from pathlib import Path
import logging
import json

# 添加项目根目录到路径
sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

from config.settings import settings
from src.core.models import SecurityEvent, Alert
from src.data_sources.base import DataSourceManager
from src.data_sources.github_api import GitHubAPISource
from src.data_sources.rss_source import RSSSource
from src.data_sources.web_scraper import WebScraperSource
from src.reports.generator import ReportGenerator
from src.utils.logger import setup_logging

# 设置日志
setup_logging()
logger = logging.getLogger(__name__)

class GitHubSentinelDaemon:
    """GitHubSentinel 后台服务"""
    
    def __init__(self):
        self.running = False
        self.data_source_manager = DataSourceManager()
        self.report_generator = ReportGenerator(
            output_dir=settings.report.output_dir,
            template_dir=settings.report.template_dir
        )
        self.events_cache = []
        self.alerts = []
        self.monitoring_thread = None
        
        # 初始化数据源
        self._initialize_data_sources()
        
        # 设置信号处理
        signal.signal(signal.SIGINT, self._signal_handler)
        signal.signal(signal.SIGTERM, self._signal_handler)
    
    def _initialize_data_sources(self):
        """初始化数据源"""
        try:
            # 获取数据源配置
            sources_config = settings.get_data_sources_config()
            
            # 注册GitHub API数据源
            if sources_config["github"]["enabled"]:
                github_source = GitHubAPISource(sources_config["github"])
                self.data_source_manager.register_source(github_source)
            
            # 注册RSS数据源
            if sources_config["rss"]["enabled"]:
                rss_source = RSSSource(sources_config["rss"])
                self.data_source_manager.register_source(rss_source)
            
            # 注册Web爬虫数据源
            if sources_config["web"]["enabled"]:
                web_source = WebScraperSource(sources_config["web"])
                self.data_source_manager.register_source(web_source)
            
            logger.info("数据源初始化完成")
            
        except Exception as e:
            logger.error(f"初始化数据源失败: {e}")
    
    def _signal_handler(self, signum, frame):
        """信号处理函数"""
        logger.info(f"收到信号 {signum}，正在停止服务...")
        self.stop()
    
    async def monitor_security_events(self):
        """监控安全事件"""
        try:
            logger.info("开始监控安全事件...")
            
            # 获取所有数据源的事件
            events = await self.data_source_manager.fetch_all_events()
            
            # 检查新事件
            new_events = self._filter_new_events(events)
            
            if new_events:
                logger.info(f"发现 {len(new_events)} 个新安全事件")
                self.events_cache.extend(new_events)
                
                # 生成告警
                self._generate_alerts(new_events)
                
                # 保存事件到文件
                self._save_events_to_file()
            else:
                logger.info("未发现新的安全事件")
            
            # 更新数据源状态
            self._update_sources_status()
            
        except Exception as e:
            logger.error(f"监控安全事件时出错: {e}")
    
    def _filter_new_events(self, events: list) -> list:
        """过滤新事件"""
        if not self.events_cache:
            return events
        
        # 基于事件ID和时间戳过滤
        existing_ids = {event.id for event in self.events_cache}
        new_events = []
        
        for event in events:
            if event.id not in existing_ids:
                new_events.append(event)
        
        return new_events
    
    def _generate_alerts(self, events: list):
        """生成告警"""
        for event in events:
            # 检查是否需要生成告警
            if event.security_level.value in ['critical', 'high']:
                alert = Alert(
                    id=f"alert_{event.id}",
                    title=f"安全告警: {event.title}",
                    message=f"发现{event.security_level.value}级别安全事件: {event.description}",
                    level=event.security_level,
                    source=event.source_type.value,
                    event_id=event.id
                )
                self.alerts.append(alert)
                logger.warning(f"生成告警: {alert.title}")
    
    def _save_events_to_file(self):
        """保存事件到文件"""
        try:
            events_file = Path(settings.daemon.log_file).parent / "events.json"
            
            # 转换为字典格式
            events_data = [event.to_dict() for event in self.events_cache]
            
            with open(events_file, 'w', encoding='utf-8') as f:
                json.dump(events_data, f, ensure_ascii=False, indent=2)
            
            logger.info(f"事件数据已保存到: {events_file}")
            
        except Exception as e:
            logger.error(f"保存事件数据失败: {e}")
    
    def _update_sources_status(self):
        """更新数据源状态"""
        try:
            status = self.data_source_manager.get_all_status()
            status_file = Path(settings.daemon.log_file).parent / "sources_status.json"
            
            with open(status_file, 'w', encoding='utf-8') as f:
                json.dump(status, f, ensure_ascii=False, indent=2)
            
        except Exception as e:
            logger.error(f"更新数据源状态失败: {e}")
    
    async def generate_periodic_report(self):
        """生成定期报告"""
        try:
            if not self.events_cache:
                logger.info("暂无事件数据，跳过报告生成")
                return
            
            logger.info("开始生成定期报告...")
            
            # 生成HTML报告
            report_path = self.report_generator.generate_report(self.events_cache, "html")
            logger.info(f"定期报告已生成: {report_path}")
            
            # 生成JSON报告
            json_report_path = self.report_generator.generate_report(self.events_cache, "json")
            logger.info(f"JSON报告已生成: {json_report_path}")
            
        except Exception as e:
            logger.error(f"生成定期报告失败: {e}")
    
    def _monitoring_loop(self):
        """监控循环"""
        while self.running:
            try:
                # 运行监控任务
                asyncio.run(self.monitor_security_events())
                
                # 等待下次监控
                time.sleep(settings.monitoring.interval)
                
            except Exception as e:
                logger.error(f"监控循环出错: {e}")
                time.sleep(60)  # 出错后等待1分钟再重试
    
    def _schedule_tasks(self):
        """调度任务"""
        # 每小时生成一次报告
        schedule.every().hour.do(lambda: asyncio.run(self.generate_periodic_report()))
        
        # 每天凌晨2点清理旧数据
        schedule.every().day.at("02:00").do(self._cleanup_old_data)
        
        logger.info("任务调度已设置")
    
    def _cleanup_old_data(self):
        """清理旧数据"""
        try:
            # 保留最近7天的事件
            cutoff_date = datetime.now() - timedelta(days=7)
            self.events_cache = [
                event for event in self.events_cache 
                if event.created_at > cutoff_date
            ]
            
            # 清理已确认的告警
            self.alerts = [
                alert for alert in self.alerts 
                if not alert.is_acknowledged
            ]
            
            logger.info("旧数据清理完成")
            
        except Exception as e:
            logger.error(f"清理旧数据失败: {e}")
    
    def start(self):
        """启动服务"""
        try:
            logger.info("正在启动 GitHubSentinel 后台服务...")
            
            # 创建PID文件
            pid_file = Path(settings.daemon.pid_file)
            pid_file.parent.mkdir(parents=True, exist_ok=True)
            
            with open(pid_file, 'w') as f:
                f.write(str(os.getpid()))
            
            self.running = True
            
            # 设置任务调度
            self._schedule_tasks()
            
            # 启动监控线程
            self.monitoring_thread = threading.Thread(target=self._monitoring_loop)
            self.monitoring_thread.daemon = True
            self.monitoring_thread.start()
            
            logger.info("GitHubSentinel 后台服务已启动")
            
            # 主循环
            while self.running:
                schedule.run_pending()
                time.sleep(1)
            
        except Exception as e:
            logger.error(f"启动服务失败: {e}")
            self.stop()
    
    def stop(self):
        """停止服务"""
        logger.info("正在停止 GitHubSentinel 后台服务...")
        
        self.running = False
        
        # 删除PID文件
        try:
            pid_file = Path(settings.daemon.pid_file)
            if pid_file.exists():
                pid_file.unlink()
        except Exception as e:
            logger.error(f"删除PID文件失败: {e}")
        
        # 等待监控线程结束
        if self.monitoring_thread and self.monitoring_thread.is_alive():
            self.monitoring_thread.join(timeout=5)
        
        logger.info("GitHubSentinel 后台服务已停止")
        sys.exit(0)

def main():
    """主函数"""
    try:
        # 创建并启动后台服务
        daemon = GitHubSentinelDaemon()
        daemon.start()
        
    except KeyboardInterrupt:
        logger.info("收到中断信号，正在退出...")
    except Exception as e:
        logger.error(f"服务运行出错: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
