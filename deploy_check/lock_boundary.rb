# frozen_string_literal: true

# 部署锁定演练的参考接入（被检对象）。
#
# 该文件模拟一个上线中的 Ruby 服务：它用 Dry::Configurable 声明两类状态——
#   1. +runtime_stats+：获准在启动锁定后继续被运行统计使用的可变对象（唯一的活边界）；
#   2. +security+：启动时经批准的安全设置（嵌套 Config），锁定后任何声明面写入都必须被拒绝。
#
# 部署检查 +deployment_drill.rb+ 只通过公开 API（config / finalize! / 读取者方法）
# 验证真实读值，不依赖 gem 内部实例变量。

module DeploymentLockCheck
  REPO_ROOT = File.expand_path("..", __dir__)

  # 允许在不经过 .feedback/bundle-env、直接用系统 Ruby 运行时，也能加载本仓库快照
  # （lib 下的 dry-configurable 与 .feedback/vendor 中固定的 zeitwerk / dry-core）。
  $LOAD_PATH.unshift(File.join(REPO_ROOT, "lib"))
  Dir.glob(File.join(REPO_ROOT, ".feedback", "vendor", "ruby", "*", "gems", "*", "lib")).each do |vendor_lib|
    $LOAD_PATH << vendor_lib
  end

  require "dry/configurable"
  require "dry/configurable/version"

  # 启动批准记录：等价于上线前签发的安全配置基线（审批单 / 环境变量 / 部署清单）。
  APPROVED_SECURITY = {
    mode: :strict,
    approval_id: "SEC-APPROVED-20261205-0001",
    min_tls_version: "1.3"
  }.freeze

  # 演练中的“临时对象更新”载荷：一次性探针，带本次演练的唯一标记。
  TemporaryProbe = Data.define(:run_id, :marker, :sequence)

  # 获准继续使用的运行统计对象。
  #
  # 它是普通 Ruby 对象：Dry::Configurable 的 +finalize!+ 默认只冻结 Config 声明面，
  # 不会冻结作为值持有的业务对象，因此这里的更新 API 在启动锁定后依然可用，
  # 且通过同一对象引用被所有读取者即时看到。
  class RuntimeStatistics
    def initialize
      @mutex = Mutex.new
      @counters = Hash.new(0)
      @probes = []
      @sequence = 0
    end

    # 获准的计数更新入口。
    def record_counter(name, amount = 1)
      @mutex.synchronize { @counters[name] += amount }
      self
    end

    # 演练规定的唯一一次“临时对象更新”：把临时探针对象登记进统计。
    def apply_probe(probe)
      @mutex.synchronize do
        @sequence += 1
        @probes << probe
        @counters[:temporary_probe] += 1
      end
      self
    end

    def counter(name)
      @mutex.synchronize { @counters[name] }
    end

    def latest_probe
      @mutex.synchronize { @probes.last }
    end

    def probe_count
      @mutex.synchronize { @probes.size }
    end

    def sequence
      @mutex.synchronize { @sequence }
    end

    def snapshot
      @mutex.synchronize do
        { counters: @counters.dup, probes: @probes.dup }
      end
    end
  end

  # 读取者一：运行统计读取者（值班看统计值的那一路）。
  class StatsReader
    def initialize(config)
      @config = config
    end

    def stats_object
      @config.runtime_stats
    end

    def marker
      stats_object.latest_probe&.marker
    end

    def temporary_probe_counter
      stats_object.counter(:temporary_probe)
    end

    def snapshot
      stats_object.snapshot
    end
  end

  # 读取者二：安全策略读取者（值班核对启动批准固定配置的那一路）。
  class SecurityReader
    def initialize(config)
      @config = config
    end

    # 真实读取嵌套安全配置的每个批准值。
    def security_snapshot
      security = @config.security
      {
        mode: security.mode,
        approval_id: security.approval_id,
        min_tls_version: security.min_tls_version
      }
    end

    # 第二路读取者同时独立读取同一统计对象，用于交叉验证共享来源。
    def stats_marker
      @config.runtime_stats.latest_probe&.marker
    end

    def stats_object
      @config.runtime_stats
    end
  end

  # 被接入的服务：实例级 Dry::Configurable（include），
  # 因而可以模拟多个使用相同默认的在跑实例。
  class GatewayService
    include Dry::Configurable

    setting :service_name, default: "run-control-gateway"

    # 运行统计边界。
    #
    # 默认值是自定义对象且没有声明 +mutable/+cloneable+，Dry::Configurable 不会对它
    # 做 dup（见 Setting#to_value：只有 Array/Hash/Set/Config 或显式 mutable 的默认值
    # 才复制）。因此同一个类的所有实例首次读取 +runtime_stats+ 时拿到的是同一个对象
    # 引用——这正是“一个统计对象由获准的运行统计继续使用”的接线，也是部署检查要
    # 逐实例核对的默认共享行为。
    setting :runtime_stats, default: RuntimeStatistics.new

    # 启动时批准的安全设置。带块的 setting 编译为嵌套 Config；
    # +finalize!+ 会递归冻结父 Config 与每一层嵌套 Config，
    # 所以 +config.security.mode = ...+ 这类直接赋值在锁定后必然被拒。
    setting :security do
      setting :mode, default: APPROVED_SECURITY[:mode]
      setting :approval_id, default: APPROVED_SECURITY[:approval_id]
      setting :min_tls_version, default: APPROVED_SECURITY[:min_tls_version]
    end
  end
end
