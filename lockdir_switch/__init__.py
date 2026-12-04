"""lockdir_switch —— 文件锁目录权限收窄的本地预检与迁移演练工具。

工作流：
  1. ``preflight`` 只读核对锁目录与标记文件的属主/权限、用 filelock 探测
     活跃持有状态，只输出影响面与切换时间判断，不做任何修改。
  2. ``migrate`` 按检查结果执行幂等收窄（属主/模式），带 JSON 检查点，
     中断后重跑会重新执行同一套检查并按读回结果继续。
  3. ``status`` 读取检查点并重新核对读回权限与持有状态，供维护者决策。
  4. ``acceptance`` 用三个临时目录部署记录完成验收：旧锁尚在 / 旧锁归还 /
     设置权限报错（含同检查续跑）。
"""

from __future__ import annotations

__version__ = "1.0.0"

VERDICT_READY = "READY_TO_SWITCH"
VERDICT_ALREADY = "ALREADY_TARGET"
VERDICT_COMPLETED = "SWITCH_COMPLETED"
VERDICT_WAIT = "WAIT_HOLDERS"
VERDICT_GRACE_EXPIRED = "GRACE_EXPIRED"
VERDICT_BLOCKED_CONFIG = "BLOCKED_CONFIG"
VERDICT_BLOCKED_PRIVILEGE = "BLOCKED_PRIVILEGE"
VERDICT_PERMISSION_FAILED = "PERMISSION_FAILED"

EXIT_OK = 0
EXIT_WAIT = 2
EXIT_BLOCKED = 3
EXIT_ERROR = 4
