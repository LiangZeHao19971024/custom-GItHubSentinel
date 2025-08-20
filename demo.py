#!/usr/bin/env python3
"""
GitHubSentinel v1.0 演示脚本
"""
import asyncio
import sys
import os
from datetime import datetime

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

from src.core.models import SecurityEvent, SecurityLevel, EventType, SourceType
from src.data_sources.base import DataSourceManager
from src.data_sources.github_api import GitHubAPISource
from src.data_sources.rss_source import RSSSource
from src.data_sources.web_scraper import WebScraperSource
from src.reports.generator import ReportGenerator
from config.settings import settings

async def demo_data_sources():
    """演示数据源功能"""
    print("🔍 演示数据源功能...")
    
    # 创建数据源管理器
    manager = DataSourceManager()
    
    # 创建模拟数据源配置
    github_config = {
        "enabled": True,
        "token": None,  # 演示时不使用真实token
        "timeout": 10,
        "rate_limit": 1000
    }
    
    rss_config = {
        "enabled": True,
        "feeds": ["https://github.blog/feed/"],
        "timeout": 10
    }
    
    web_config = {
        "enabled": True,
        "sites": ["https://github.com/trending"],
        "timeout": 10,
        "user_agent": "GitHubSentinel-Demo/1.0"
    }
    
    # 注册数据源
    github_source = GitHubAPISource(github_config)
    rss_source = RSSSource(rss_config)
    web_source = WebScraperSource(web_config)
    
    manager.register_source(github_source)
    manager.register_source(rss_source)
    manager.register_source(web_source)
    
    print(f"✅ 已注册 {len(manager.sources)} 个数据源")
    
    # 获取数据源状态
    status = manager.get_all_status()
    for name, source_status in status.items():
        print(f"  - {name}: {'启用' if source_status['enabled'] else '禁用'}")
    
    return manager

def demo_report_generation():
    """演示报告生成功能"""
    print("\n📊 演示报告生成功能...")
    
    # 创建报告生成器
    generator = ReportGenerator(
        output_dir="data/reports",
        template_dir="src/reports/templates"
    )
    
    # 创建模拟安全事件
    events = [
        SecurityEvent(
            id="demo_1",
            title="演示漏洞事件",
            description="这是一个演示用的安全漏洞事件，用于展示系统功能。",
            event_type=EventType.VULNERABILITY,
            security_level=SecurityLevel.HIGH,
            source_type=SourceType.GITHUB_API,
            source_url="https://example.com/demo1",
            repository="demo/repo1",
            author="demo_user",
            tags=["demo", "vulnerability"],
            metadata={"demo": True}
        ),
        SecurityEvent(
            id="demo_2",
            title="演示恶意软件事件",
            description="这是一个演示用的恶意软件事件，用于展示系统功能。",
            event_type=EventType.MALWARE,
            security_level=SecurityLevel.CRITICAL,
            source_type=SourceType.RSS_FEED,
            source_url="https://example.com/demo2",
            repository="demo/repo2",
            author="demo_user",
            tags=["demo", "malware"],
            metadata={"demo": True}
        ),
        SecurityEvent(
            id="demo_3",
            title="演示钓鱼攻击事件",
            description="这是一个演示用的钓鱼攻击事件，用于展示系统功能。",
            event_type=EventType.PHISHING,
            security_level=SecurityLevel.MEDIUM,
            source_type=SourceType.WEB_SCRAPING,
            source_url="https://example.com/demo3",
            repository="demo/repo3",
            author="demo_user",
            tags=["demo", "phishing"],
            metadata={"demo": True}
        )
    ]
    
    print(f"✅ 创建了 {len(events)} 个演示事件")
    
    # 生成仪表板数据
    dashboard_data = generator.generate_dashboard_data(events)
    print(f"📈 仪表板数据:")
    print(f"  - 总事件数: {dashboard_data['total_events']}")
    print(f"  - 按级别分布: {dashboard_data['events_by_level']}")
    print(f"  - 按类型分布: {dashboard_data['events_by_type']}")
    
    # 生成报告
    try:
        json_report = generator.generate_report(events, "json")
        print(f"✅ JSON报告已生成: {json_report}")
        
        csv_report = generator.generate_report(events, "csv")
        print(f"✅ CSV报告已生成: {csv_report}")
        
        html_report = generator.generate_report(events, "html")
        print(f"✅ HTML报告已生成: {html_report}")
        
    except Exception as e:
        print(f"⚠️ 报告生成时出现警告: {e}")
    
    return events

def demo_configuration():
    """演示配置功能"""
    print("\n⚙️ 演示配置功能...")
    
    print("📋 当前系统配置:")
    config = settings.to_dict()
    
    print(f"  - GitHub API: {'已配置' if config['github']['token'] else '未配置'}")
    print(f"  - 监控间隔: {config['monitoring']['interval']} 秒")
    print(f"  - 报告间隔: {config['report']['interval']} 秒")
    print(f"  - Web端口: {config['web']['port']}")
    print(f"  - 启用数据源: {config['monitoring']['enabled_sources']}")
    
    print("✅ 配置演示完成")

def main():
    """主演示函数"""
    print("🚀 GitHubSentinel v1.0 功能演示")
    print("=" * 50)
    
    try:
        # 演示配置
        demo_configuration()
        
        # 演示数据源
        manager = asyncio.run(demo_data_sources())
        
        # 演示报告生成
        events = demo_report_generation()
        
        print("\n" + "=" * 50)
        print("🎉 演示完成！")
        print("\n📝 下一步:")
        print("1. 配置 .env 文件（参考 env.example）")
        print("2. 运行 'python run_web.py' 启动Web界面")
        print("3. 运行 'python run_daemon.py' 启动后台服务")
        print("4. 运行 'python run_tests.py' 执行测试")
        
    except Exception as e:
        print(f"❌ 演示过程中出现错误: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
