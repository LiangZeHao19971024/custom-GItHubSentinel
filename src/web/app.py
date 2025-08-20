"""
GitHubSentinel Web 界面
"""
import gradio as gr
import asyncio
import logging
from datetime import datetime, timedelta
from typing import List, Dict, Any
import sys
import os

# 添加项目根目录到路径
sys.path.append(os.path.dirname(os.path.dirname(os.path.dirname(__file__))))

from config.settings import settings
from src.core.models import SecurityEvent, SecurityLevel, EventType, SourceType
from src.data_sources.base import DataSourceManager
from src.data_sources.github_api import GitHubAPISource
from src.data_sources.rss_source import RSSSource
from src.data_sources.web_scraper import WebScraperSource
from src.reports.generator import ReportGenerator
from src.utils.logger import setup_logging

# 设置日志
setup_logging()
logger = logging.getLogger(__name__)

class GitHubSentinelWebApp:
    """GitHubSentinel Web应用"""
    
    def __init__(self):
        self.data_source_manager = DataSourceManager()
        self.report_generator = ReportGenerator(
            output_dir=settings.report.output_dir,
            template_dir=settings.report.template_dir
        )
        self.events_cache = []
        self.last_update = None
        
        # 初始化数据源
        self._initialize_data_sources()
    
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
    
    async def fetch_events(self) -> List[SecurityEvent]:
        """获取安全事件"""
        try:
            events = await self.data_source_manager.fetch_all_events()
            self.events_cache = events
            self.last_update = datetime.now()
            logger.info(f"成功获取 {len(events)} 个安全事件")
            return events
        except Exception as e:
            logger.error(f"获取安全事件失败: {e}")
            return []
    
    def get_dashboard_data(self) -> Dict[str, Any]:
        """获取仪表板数据"""
        return self.report_generator.generate_dashboard_data(self.events_cache)
    
    def generate_report(self, report_type: str = "html") -> str:
        """生成报告"""
        try:
            if not self.events_cache:
                return "暂无数据，请先获取安全事件"
            
            report_path = self.report_generator.generate_report(self.events_cache, report_type)
            return f"报告已生成: {report_path}"
        except Exception as e:
            logger.error(f"生成报告失败: {e}")
            return f"生成报告失败: {str(e)}"
    
    def get_sources_status(self) -> str:
        """获取数据源状态"""
        try:
            status = self.data_source_manager.get_all_status()
            status_text = "## 数据源状态\n\n"
            
            for source_name, source_status in status.items():
                status_text += f"### {source_name}\n"
                status_text += f"- 启用状态: {'✅ 启用' if source_status['enabled'] else '❌ 禁用'}\n"
                status_text += f"- 最后检查: {source_status['last_check']}\n"
                status_text += f"- 事件数量: {source_status['events_count']}\n"
                status_text += f"- 错误次数: {source_status['error_count']}\n"
                if source_status['last_error']:
                    status_text += f"- 最后错误: {source_status['last_error']}\n"
                status_text += f"- 数据源类型: {source_status['source_type']}\n\n"
            
            return status_text
        except Exception as e:
            logger.error(f"获取数据源状态失败: {e}")
            return f"获取数据源状态失败: {str(e)}"
    
    def format_events_display(self, events: List[SecurityEvent]) -> str:
        """格式化事件显示"""
        if not events:
            return "暂无安全事件"
        
        display_text = f"## 安全事件列表 (共 {len(events)} 个)\n\n"
        
        for i, event in enumerate(events[:20], 1):  # 只显示前20个
            display_text += f"### {i}. {event.title}\n"
            display_text += f"**级别:** {event.security_level.value.upper()}\n"
            display_text += f"**类型:** {event.event_type.value}\n"
            display_text += f"**来源:** {event.source_type.value}\n"
            display_text += f"**时间:** {event.created_at.strftime('%Y-%m-%d %H:%M:%S')}\n"
            if event.repository:
                display_text += f"**仓库:** {event.repository}\n"
            if event.author:
                display_text += f"**作者:** {event.author}\n"
            display_text += f"**描述:** {event.description[:200]}...\n"
            display_text += f"**链接:** {event.source_url}\n"
            if event.tags:
                display_text += f"**标签:** {', '.join(event.tags)}\n"
            display_text += "\n---\n\n"
        
        if len(events) > 20:
            display_text += f"... 还有 {len(events) - 20} 个事件未显示\n"
        
        return display_text

def create_web_interface():
    """创建Web界面"""
    app = GitHubSentinelWebApp()
    
    with gr.Blocks(
        title="GitHubSentinel v1.0",
        theme=gr.themes.Soft(),
        css="""
        .gradio-container {
            max-width: 1200px !important;
        }
        .status-box {
            background-color: #f8f9fa;
            border: 1px solid #dee2e6;
            border-radius: 8px;
            padding: 1rem;
            margin: 1rem 0;
        }
        """
    ) as interface:
        gr.Markdown("# 🔒 GitHubSentinel v1.0 - 智能安全监控系统")
        gr.Markdown("GitHubSentinel 是一个智能的 GitHub 安全监控和分析工具，提供多源数据获取、自动报告生成和实时监控功能。")
        
        with gr.Tabs():
            # 仪表板标签页
            with gr.TabItem("📊 仪表板"):
                with gr.Row():
                    with gr.Column(scale=1):
                        gr.Markdown("### 控制面板")
                        fetch_btn = gr.Button("🔄 获取最新数据", variant="primary")
                        status_output = gr.Textbox(
                            label="状态信息",
                            lines=3,
                            interactive=False
                        )
                        
                        gr.Markdown("### 报告生成")
                        report_type = gr.Dropdown(
                            choices=["html", "json", "csv"],
                            value="html",
                            label="报告格式"
                        )
                        generate_report_btn = gr.Button("📄 生成报告", variant="secondary")
                        report_output = gr.Textbox(
                            label="报告生成结果",
                            lines=2,
                            interactive=False
                        )
                    
                    with gr.Column(scale=2):
                        gr.Markdown("### 实时统计")
                        stats_output = gr.Markdown("点击'获取最新数据'查看统计信息")
                        
                        gr.Markdown("### 最近事件")
                        events_output = gr.Markdown("点击'获取最新数据'查看事件列表")
            
            # 数据源管理标签页
            with gr.TabItem("🔧 数据源管理"):
                gr.Markdown("### 数据源配置和状态")
                sources_status_btn = gr.Button("📊 查看数据源状态")
                sources_status_output = gr.Markdown("点击按钮查看数据源状态")
            
            # 配置标签页
            with gr.TabItem("⚙️ 系统配置"):
                gr.Markdown("### 当前配置")
                config_output = gr.JSON(
                    value=settings.to_dict(),
                    label="系统配置",
                    interactive=False
                )
                
                gr.Markdown("### 配置说明")
                gr.Markdown("""
                - **GitHub Token**: GitHub API 访问令牌，用于获取安全公告和仓库信息
                - **监控间隔**: 自动监控的时间间隔（秒）
                - **报告间隔**: 自动生成报告的时间间隔（秒）
                - **启用数据源**: 选择要启用的数据源类型
                
                配置修改需要重启应用才能生效。
                """)
            
            # 帮助标签页
            with gr.TabItem("❓ 帮助"):
                gr.Markdown("""
                ## GitHubSentinel v1.0 使用指南
                
                ### 功能特性
                - 🔍 **多源数据获取**: 支持 GitHub API、RSS 源、Web 爬虫等多种数据源
                - 📊 **智能报告生成**: 自动分析安全事件并生成详细报告
                - 🌐 **实时监控**: 持续监控安全威胁和漏洞信息
                - 📈 **数据可视化**: 图表和统计信息展示
                
                ### 使用步骤
                1. **获取数据**: 点击"获取最新数据"按钮从各个数据源获取安全事件
                2. **查看统计**: 在仪表板中查看事件统计和趋势分析
                3. **生成报告**: 选择报告格式并生成详细的安全报告
                4. **监控状态**: 在数据源管理页面查看各数据源的运行状态
                
                ### 数据源说明
                - **GitHub API**: 获取 GitHub 安全公告、趋势仓库中的安全问题
                - **RSS 源**: 监控安全相关的 RSS 订阅源
                - **Web 爬虫**: 从安全网站抓取相关信息
                
                ### 报告格式
                - **HTML**: 美观的网页报告，包含图表和详细分析
                - **JSON**: 结构化的数据格式，便于程序处理
                - **CSV**: 表格格式，便于在 Excel 中分析
                
                ### 注意事项
                - 首次使用建议配置 GitHub Token 以获得更好的数据获取效果
                - 报告文件保存在 `data/reports` 目录下
                - 系统会自动过滤和分类安全相关的事件
                """)
        
        # 事件处理函数
        async def fetch_events_handler():
            """获取事件处理函数"""
            try:
                await app.fetch_events()
                dashboard_data = app.get_dashboard_data()
                
                # 生成统计信息
                stats_text = f"""
                ## 📊 实时统计
                
                - **总事件数**: {dashboard_data['total_events']}
                - **严重事件**: {dashboard_data['events_by_level'].get('critical', 0)}
                - **高级事件**: {dashboard_data['events_by_level'].get('high', 0)}
                - **中级事件**: {dashboard_data['events_by_level'].get('medium', 0)}
                - **低级事件**: {dashboard_data['events_by_level'].get('low', 0)}
                
                ### 事件类型分布
                """
                for event_type, count in dashboard_data['events_by_type'].items():
                    stats_text += f"- **{event_type}**: {count}\n"
                
                # 格式化事件显示
                events_text = app.format_events_display(app.events_cache)
                
                status_msg = f"✅ 成功获取 {len(app.events_cache)} 个安全事件\n最后更新: {app.last_update.strftime('%Y-%m-%d %H:%M:%S')}"
                
                return status_msg, stats_text, events_text
                
            except Exception as e:
                error_msg = f"❌ 获取数据失败: {str(e)}"
                return error_msg, "获取数据失败", "获取数据失败"
        
        def generate_report_handler(report_type):
            """生成报告处理函数"""
            return app.generate_report(report_type)
        
        def get_sources_status_handler():
            """获取数据源状态处理函数"""
            return app.get_sources_status()
        
        # 绑定事件
        fetch_btn.click(
            fetch_events_handler,
            outputs=[status_output, stats_output, events_output]
        )
        
        generate_report_btn.click(
            generate_report_handler,
            inputs=[report_type],
            outputs=[report_output]
        )
        
        sources_status_btn.click(
            get_sources_status_handler,
            outputs=[sources_status_output]
        )
    
    return interface

def main():
    """主函数"""
    try:
        # 创建Web界面
        interface = create_web_interface()
        
        # 启动服务
        interface.launch(
            server_name=settings.web.host,
            server_port=settings.web.port,
            share=False,
            debug=settings.web.debug,
            show_error=True
        )
        
    except Exception as e:
        logger.error(f"启动Web界面失败: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()
