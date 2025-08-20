# GitHubSentinel v1.0

GitHubSentinel 是一个智能的 GitHub 安全监控和分析工具，提供自定义信息渠道获取、自动报告生成、Web界面和后台监控服务。

## 功能特性

- 🔍 **多源数据获取**: 支持 GitHub API、RSS 源、Web 爬虫等多种数据源
- 📊 **智能报告生成**: 自动分析安全事件并生成详细报告
- 🌐 **Gradio Web界面**: 用户友好的交互式界面
- 🔄 **Daemon Service**: 后台自动监控服务
- 🧪 **完整测试覆盖**: 单元测试和集成测试
- 📈 **数据可视化**: 图表和统计信息展示

## 项目结构

```
GitHubSentinel/
├── src/
│   ├── core/           # 核心功能模块
│   ├── data_sources/   # 数据源适配器
│   ├── reports/        # 报告生成器
│   ├── web/           # Web界面
│   ├── daemon/        # 后台服务
│   └── utils/         # 工具函数
├── tests/             # 测试代码
├── config/            # 配置文件
├── data/              # 数据存储
├── logs/              # 日志文件
└── docs/              # 文档
```

## 安装和使用

1. 克隆项目
```bash
git clone <repository-url>
cd GitHubSentinel
```

2. 安装依赖
```bash
pip install -r requirements.txt
```

3. 配置环境变量
```bash
cp .env.example .env
# 编辑 .env 文件，添加必要的配置
```

4. 运行测试
```bash
pytest tests/
```

5. 启动 Web 界面
```bash
python src/web/app.py
```

6. 启动后台服务
```bash
python src/daemon/service.py
```

## 配置说明

在 `.env` 文件中配置以下参数：

- `GITHUB_TOKEN`: GitHub API 访问令牌
- `DATABASE_URL`: 数据库连接字符串
- `LOG_LEVEL`: 日志级别
- `REPORT_INTERVAL`: 报告生成间隔
- `MONITOR_INTERVAL`: 监控间隔

## 开发指南

### 添加新的数据源

1. 在 `src/data_sources/` 目录下创建新的适配器类
2. 继承 `BaseDataSource` 类
3. 实现必要的方法
4. 在配置文件中注册新的数据源

### 自定义报告模板

1. 在 `src/reports/templates/` 目录下创建 Jinja2 模板
2. 在 `ReportGenerator` 中添加新的报告类型
3. 更新配置文件

## 测试

运行所有测试：
```bash
pytest tests/ -v --cov=src
```

运行特定测试：
```bash
pytest tests/test_data_sources.py -v
```

## 许可证

MIT License

## 贡献

欢迎提交 Issue 和 Pull Request！
