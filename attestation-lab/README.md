# attestation-lab

对照实验：in-toto Link 记录的运行环境 vs 实际启动的进程。结论见
[`report/FINDINGS.md`](report/FINDINGS.md)。

## 布局

- `bin/build_step.py` — 受控本地小程序，自报 pid/ppid/argv/cwd/环境/采样时刻并写产物。
- `bin/wrapper_set_workdir.sh` — 包装器，先 `cd project/subpkg` 再 `exec` 同一程序。
- `runner/surrogate_runner.py` — 替身 in-toto 记录器（复刻 Link 语义）+ 外部观察器
  （`lsof`/procfs 读子进程 cwd、采样时间线、观察边界标记）。
- `runner/run_protected_builds.py` — 用真实 `runlib.in_toto_run` 与替身各跑两条构建。
- `runner/crosscheck.py` — Link 字段与真实进程证据逐项对证，并套用披露策略。
- `config/disclosure.json` — 审核允许的环境字段、环境变量白名单与脱敏规则。
- `project/` — 同一被构建项目（含 `subpkg/`）；`out/` — 全部记录与报告。

## 运行

```sh
# 在仓库根目录，使用仓库自带 venv
.venv/bin/python attestation-lab/runner/run_protected_builds.py
.venv/bin/python attestation-lab/runner/crosscheck.py
grep -r "super-secret-value" attestation-lab/out/   # 期望无任何输出
```

## 一句话结论

`environment.workdir` 是记录器**父进程**在子进程退出后采的 `getcwd()`，
包装器或子进程自身改变的工作目录不会进入该字段；包装器构建中该字段与
`lsof` 实测的子进程 cwd 冲突，且 Link 无时间戳、不承载环境变量值。
