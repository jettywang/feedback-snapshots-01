from setuptools import setup

# 旧入口：显式 use_scm_version 关键字（setuptools setup_keywords 钩子）。
# version_file 等价于旧文档里的 write_to，把解析出的版本写进包内。
setup(
    name="drilllegacy",
    packages=["drilllegacy"],
    use_scm_version={
        "version_file": "drilllegacy/_version.py",
    },
)
