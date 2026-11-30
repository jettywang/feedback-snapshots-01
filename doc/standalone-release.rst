==========================================================
 MachOStandalone 发布边界、批准身份与可恢复演练
==========================================================

本文结合源码说明 :class:`macholib.MachOStandalone.MachOStandalone` 的拷贝与
load-command 重写逻辑，给出一次可恢复的发布边界、批准（代码签名）身份如何随
框架版本和路径改写变化、哪些失败可以安全复用已准备文件，以及如何清点目标目录、
区分“旧批准版本”和“本次复制残留”。

配套的最小临时目录演练脚本：``scripts/standalone_release_drill.sh``，
所有产物都在 ``$TMPDIR`` 下，不改动仓库本身。

.. note::

   下文“批准/重新批准”指 macOS 代码签名（``codesign``）。macholib 只改写
   Mach-O load commands，本身不签名；改写会使已嵌入的签名失效，需要在产物上
   重新签名。


1. 拷贝与重写逻辑核对
=====================

入口是 :meth:`MachOStandalone.run`
(``macholib/MachOStandalone.py:110``)，分三个阶段：

1. 扫描 ``base`` 内所有 Mach-O（``iter_platform_files``，
   ``macholib/util.py:230``），对每个文件 ``mm.run_file`` 建依赖图。
2. 图解析期间通过 :meth:`MachOStandalone.locate`
   (``macholib/MachOStandalone.py:61``) 决定每个非系统依赖“就地保留”还是
   “拷贝进 bundle”，结果缓存在 ``self.changemap``
   (``macholib/MachOStandalone.py:46``)。
3. 对图中的每个 Mach-O 调用 ``rewriteLoadCommands``
   (``macholib/MachO.py:381``)，用内部 ``changefunc``
   (``macholib/MachOStandalone.py:138``) 把旧路径映射成
   ``@executable_path/..`` 相对路径，再以 ``rb+`` 原地写回
   (``macholib/MachOStandalone.py:160-181``)。

两类拷贝目标：

* 普通 dylib：:meth:`copy_dylib`
  (``macholib/MachOStandalone.py:81``) →
  :func:`mergecopy` (``macholib/util.py:111``)，平铺到
  ``Contents/Frameworks/<basename>``。符号链接按 ``realpath`` 的 basename
  落地，避免同一库经不同软链被复制两份。
* 框架：:meth:`copy_framework`
  (``macholib/MachOStandalone.py:101``) →
  :func:`mergetree` (``macholib/util.py:121``)，整棵
  ``<Name>.framework``（含 ``Versions/<版本>/``、符号链接、资源）合并到
  ``Contents/Frameworks/<Name>.framework``，版本目录原样保留。

两个关键守卫：

* “目标已存在就不再拷贝”：``copy_dylib`` / ``copy_framework`` 都先
  ``os.path.exists(dest)`` 判断 (``MachOStandalone.py:91,105``)；
  即使进入拷贝，``mergecopy`` 还有 mtime 门控
  (``util.py:115``)——目标 mtime ≥ 源 mtime 就跳过。
* 写回前若文件只读，:func:`flipwritable` (``util.py:46``) 临时加写权限，
  ``finally`` 里恢复原模式 (``MachOStandalone.py:169-178``)。


2. 路径/框架版本如何决定（选择表）
==================================

``locate`` 的判断顺序即发布选择规则，全部在
``macholib/MachOStandalone.py:61-79``，节点分类在
``getClass`` (``MachOStandalone.py:53-59``)：

.. list-table::
   :header-rows: 1
   :widths: 22 30 24 24

   * - 依赖类型 / 判定
     - 代码依据
     - 是否拷贝
     - load command 改写结果
   * - 系统路径 ``/System``、``/usr``
       （``/usr/local`` 除外）
     - ``in_system_path`` ``util.py:175``；
       ``locate`` 第 62 行直接返回原路径；
       节点降级为 ``ExcludedMachO``
     - 否
     - 保持系统绝对路径，不重写
   * - 已在 ``base`` bundle 内
     - ``locate`` 第 64 行
       ``filename.startswith(self.base)``
     - 否（就地）
     - 映射为
       ``@executable_path/..`` 相对路径
   * - 命中 ``self.excludes`` 前缀
       （用于保留旧框架/旧批准）
     - ``getClass`` 第 56 行、
       ``locate`` 第 66 行
     - 否
     - 保持原绝对路径，不重写，
       旧签名不被触碰
   * - 普通非系统 dylib
     - ``framework_info`` 返回 None，
       走 ``copy_dylib`` (第 72-75 行)
     - 是，平铺到 Frameworks
     - 改为
       ``@executable_path/../Frameworks/<lib>``
   * - 版本化框架
       ``Name.framework/Versions/<v>/Name``
     - ``framework_info``
       (``macholib/framework.py:22``)，
       走 ``copy_framework`` (第 76-79 行)
     - 是，整树合并，
       ``Versions/<v>`` 与软链保留
     - 改为
       ``@executable_path/../Frameworks/Name.framework/Versions/<v>/Name``
   * - dyld 无法解析的依赖
     - ``MachOGraph.locate`` 捕获
       ``ValueError`` 返回 None
       (``macholib/MachOGraph.py:58,69``)，
       节点为 ``MissingMachO``
       (``MachOGraph.py:108``)
     - 否
     - ``changefunc`` 拿到 None，该条
       command 原样保留 (``MachO.py:392``)
   * - ``@loader_path/``、``@rpath/``
     - ``changefunc`` 第 140-150 行提前返回
     - 否
     - 默认原样保留（py2app 场景）

框架版本跟随关系：重写后的路径里显式携带 ``Versions/<v>``，因此 bundle 内
保留的就是源框架的那个版本；多版本框架会随 ``mergetree`` 一并合并，
``Versions/Current`` 软链也被复制，运行时按 ``Current`` 或具体版本解析。
要在交付件里冻结某个旧版本，最直接的做法是把该框架所在前缀放进
``excludes``，使其完全不被复制/改写（见演练第 4 步的 ``legacy``）。


3. 批准身份（签名）如何随版本与路径改写
=======================================

* macholib 不读取也不更新 ``LC_CODE_SIGNATURE``；该命令在解析时被显式跳过
  (``macholib/MachO.py:325-330`` 的注释段)。因此改写 load command 后，
  嵌入签名的哈希与文件内容不再匹配，``codesign --verify`` 报
  ``invalid signature (code or signature have been modified)``。
  演练中三个被改写文件（主程序、``libdep.dylib``、框架内二进制）全部由
  VALID 变 INVALID，可复现。
* 身份边界随路径变化：dylib 的安装名（install name）和框架二进制的
  ``LC_ID_DYLIB`` 也会被 :meth:`rewriteInstallNameCommand`
  (``macholib/MachO.py:366``) 改成 bundle 内相对路径。重新签名时，
  ``codesign`` 按 Mach-O 路径/标识生成新的 Identifier，等于在新位置
  重新建立批准身份；被 ``excludes`` 保留的旧框架路径未被触碰，旧身份继续有效。
* 重新批准顺序必须由内向外：先签最内层 dylib，再签 ``.framework``
  （按 bundle 粒度签，而不是只签内部二进制），最后签主程序。覆盖已有失效
  签名需要 ``codesign --force --sign -``（普通 ``--sign -`` 会因
  “is already signed”拒绝）。
* 演练还暴露两个与签名相关的真实前提：

  - 框架根目录若出现非常规文件（如被 ``mergetree`` 一并复制进来的源码），
    会报 ``unsealed contents present in the root directory of an embedded
    framework``；标准框架根目录只应保留 ``Foo``、``Resources`` 等固定软链。
  - 目标目录里任何未被纳入清单的残留 Mach-O（如上次中断遗留）都会让整包
    签名报 ``code object is not signed ... In subcomponent: <残留>``。


4. 失败时哪些已准备文件可安全复用
==================================

.. list-table::
   :header-rows: 1
   :widths: 30 30 40

   * - 失败情形
     - 代码行为
     - 已拷贝/已改写文件能否复用
   * - 某个依赖 dyld 找不到
     - 生成 ``MissingMachO``，
       ``locate`` 返回 None，
       不抛异常，``run`` 继续
     - 可安全复用。该条 command 原样保留，
       补齐依赖后重跑即可，已拷贝文件不重拷
   * - 默认 ``Contents/Frameworks``
       目录不存在且首个依赖是 dylib
     - ``copy_dylib`` 直接 ``copy2``，
       无 makedirs → ``FileNotFoundError``
       (``MachOStandalone.py:92``)
     - 可安全复用。先
       ``mkdir -p Contents/Frameworks`` 再重跑；
       框架路径因 ``mergetree`` 自建目录不受影响
   * - 新路径比原 load command 长，
       头部空间不足
     - 先打印 WARNING
       (``MachO.py:373-379``)，写回时
       ``synchronize_size`` 抛
       ``ValueError: New Mach-O header is too
       large`` (``MachO.py:410-423``)
     - 仅出错的那个文件不可信（写回阶段异常），
       其余已拷贝文件可复用；该文件需从干净输入
       恢复后单独重跑
   * - ``mergetree`` 中个别文件拷贝失败
     - 错误累积到 ``errors``，遍历完才
       抛 ``IOError`` (``util.py:154-157``)，
       框架目录可能只合并了一半
     - 半合并框架不要凭“目录存在”信任；重跑前按
       第 5 节做清单/校验比对，缺哪个补哪个
   * - 目标只读导致写回失败
     - ``flipwritable`` 先加权限，
       ``finally`` 复位 (``MachOStandalone.py:169-178``)
     - 拷贝产物本身有效；修正权限后重跑，
       mtime 门控会跳过未变文件
   * - 后续 ``strip_files`` 失败
       (``macho_standalone.py:15``)
     - strip 是独立后置步骤
     - 已重写/已签名文件可复用，之后可单独再 strip
   * - 顶层输入路径本身不存在
     - ``run_file`` 抛
       ``ValueError: ... does not exist``
       (``MachOGraph.py:88-89``)
     - 属于输入错误而非部分产物；修好输入清单后
       整体重跑

可恢复性的根因：拷贝决策有 ``exists`` 守卫 + ``changemap``/``mergecopy``
mtime 门控，``run`` 对同一 bundle 幂等——演练中二次运行的
``libdep.dylib`` 校验和与 inode 均不变。


5. 清点目标：区分旧批准版本与本次残留
======================================

不要用“文件在不在 Frameworks 目录”判断归属，因为：

* ``copy_dylib``/``copy_framework`` 的存在守卫和 mtime 门控会让旧文件保留；
* 上次中断的残留也在同一目录，且不会被自动清理。

可靠做法是以 :meth:`run` 的返回集合为准——它返回本次实际处理的 Mach-O
``set`` (``macholib/MachOStandalone.py:180-181``)：

1. 运行前对目标目录做一次快照（路径 + sha256 + 是否在签名状态），作为
   “旧批准版本”基线。
2. 运行后保存 ``run()`` 返回的集合，即“本次产物清单”。
3. 目录实际内容减去返回集合，差集就是“本次复制残留/历史遗留”
   （演练里的 ``STALE_residue.dylib`` 即如此识别）。
4. 对返回集合内文件逐一 ``codesign --verify``；改写过的应显示 INVALID，
   重新签名后应全部 VALID。差集里的 Mach-O 要么删除，要么纳入签名，
   否则整包签名会被它阻断。
5. 判断“拷贝是否真的刷新”用校验和/inode，而不是 mtime：mtime 相同既可能
   是合法复用，也可能是陈旧未刷新；演练用同一 inode + 同一 sha256 证明是
   幂等复用而非残留。


6. 一次可恢复的发布边界（建议流程）
==================================

1. 准备干净 ``base``，预先 ``mkdir -p Contents/Frameworks``。
2. 把需要冻结旧版本/旧批准的框架前缀加入 ``s.excludes``。
3. 对目标目录做发布前快照（清单 + 哈希 + 签名状态）。
4. 运行 ``files = MachOStandalone(base).run()``，保存返回集合。
5. 用返回集合核对实际目录，识别并处置差集残留。
6. 校验框架根目录无散落未密封文件；由内向外
   ``codesign --force --sign`` 重新批准，最后整包
   ``codesign --verify``。
7. 需要符号剥离再执行 ``strip_files``；任何一步失败都可从第 4 步幂等重跑，
   已就绪文件按第 4 节规则复用。

更稳的隔离做法是把 ``dest`` 指到临时暂存目录，全部拷贝、重写、重签、校验
通过后再整体替换正式 ``Contents/Frameworks``，使半成品永远不进入发布件。


7. 最小临时目录演练
===================

脚本：``scripts/standalone_release_drill.sh``

::

    bash scripts/standalone_release_drill.sh
    # 清理： rm -rf "$TMPDIR/ms-release-drill"

脚本在 ``$TMPDIR`` 内构造版本化框架 ``Foo.framework/Versions/A``、普通
dylib、一个被 ``excludes`` 保留的 legacy dylib 和一个 app，依次演示：

* 旧 ad-hoc 批准 → ``run()`` 拷贝与重写 → 被改写文件签名全部 INVALID、
  系统路径与 excludes 路径保持不变；
* 预置的 ``STALE_residue.dylib`` 不在 ``run()`` 返回集合内，并先阻断整包
  签名、清理后再签名成功（用于核对“未完整候选/残留”）；
* 缺失依赖 ``libghost`` 走 ``MissingMachO``/None，不中断运行；
* 二次运行同 inode、同 sha256，验证幂等复用；
* 由内向外 ``codesign --force`` 重新批准后整包
  ``valid on disk`` + ``satisfies its Designated Requirement``。

.. note::

   沙箱环境可能禁止执行新签名的可执行文件（``run`` 返回 137/SIGKILL），
   这是执行策略限制，不影响 ``codesign --verify`` 对签名有效性的结论；
   在普通开发机上可直接运行该 app 验证 dyld 对
   ``@executable_path`` 的解析。
