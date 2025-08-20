#!/usr/bin/env python3
"""
GitHubSentinel 测试运行脚本
"""
import sys
import os
import subprocess

# 添加项目根目录到路径
sys.path.insert(0, os.path.dirname(os.path.abspath(__file__)))

def run_tests():
    """运行所有测试"""
    print("🔍 开始运行 GitHubSentinel v1.0 测试...")
    
    # 运行测试命令
    cmd = [
        sys.executable, "-m", "pytest",
        "tests/",
        "-v",
        "--cov=src",
        "--cov-report=html:htmlcov",
        "--cov-report=term-missing"
    ]
    
    try:
        result = subprocess.run(cmd, check=True)
        print("✅ 所有测试通过！")
        print("📊 测试覆盖率报告已生成在 htmlcov/ 目录")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ 测试失败: {e}")
        return False

def run_specific_test(test_file):
    """运行特定测试文件"""
    print(f"🔍 运行测试文件: {test_file}")
    
    cmd = [
        sys.executable, "-m", "pytest",
        f"tests/{test_file}",
        "-v"
    ]
    
    try:
        result = subprocess.run(cmd, check=True)
        print("✅ 测试通过！")
        return True
    except subprocess.CalledProcessError as e:
        print(f"❌ 测试失败: {e}")
        return False

if __name__ == "__main__":
    if len(sys.argv) > 1:
        # 运行特定测试
        test_file = sys.argv[1]
        success = run_specific_test(test_file)
    else:
        # 运行所有测试
        success = run_tests()
    
    sys.exit(0 if success else 1)
