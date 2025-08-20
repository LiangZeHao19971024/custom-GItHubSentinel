#!/usr/bin/env python3
"""
GitHubSentinel 后台服务启动脚本
"""
import sys
import os

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

if __name__ == "__main__":
    from src.daemon.service import main
    main()
