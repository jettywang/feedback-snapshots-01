# frozen_string_literal: true

# FB-20261205-WORK-58445
# 嵌套配置同名白名单的诊断场景与观测工具。
#
# 场景：同一个服务有两个嵌套小节 `ingress` 与 `egress`，各自声明一个同名叶子
# `whitelist`。两条生命周期经过 dry-configurable 中两个不同的构造调用点：
#
#   1. 默认（懒）构造：首次读取 `config.<section>.whitelist` 时，
#      Dry::Configurable::Setting#to_value 执行 `constructor.(default)`
#      -> lib/dry/configurable/setting.rb:76
#   2. 显式更新：`config.<section>.whitelist = payload`（或 configure/update）时，
#      Dry::Configurable::Config#[]= 执行 `setting.constructor.(value)`
#      -> lib/dry/configurable/config.rb:78
#
# 两处构造器抛出的 Ruby 异常文本形态相同，只看异常类/消息无法区分小节与阶段。
# 本文件提供：可复跑的双小节服务、构造轨迹、按调用栈判定真实阶段/定位点、
# 以及工单脱敏器。故障值是合成标记，仅用于复现；任何工单记录都必须经过
# TicketRedactor，不得把异常消息里的原始值写入共享工单。

require "digest"
require "pathname"

REPO_ROOT = Pathname.new(File.expand_path("../..", __dir__))
$LOAD_PATH.unshift(REPO_ROOT.join("lib").to_s) unless $LOAD_PATH.include?(REPO_ROOT.join("lib").to_s)

require "dry/configurable"
require "dry/configurable/version"

module Feedback58445
  INCIDENT_ID = "FB-20261205-WORK-58445"

  REPO_ROOT = ::REPO_ROOT

  # 合成故障值：分别出现在“默认构造失败”和“显式更新失败”的异常消息中。
  # 这些常量本身只允许存在于复现源码，禁止出现在 records/ 或工单文本里。
  SYNTHETIC_BAD_DEFAULT_ENTRY = "wl-entry-9f3c1a7e-secret-marker"
  SYNTHETIC_BAD_UPDATE_ENTRY = "wl-update-7d2b04f9-secret-marker"

  HEALTHY_INGRESS_ENTRIES = %w[ingress-edge-a1 ingress-edge-a2].freeze
  HEALTHY_EGRESS_ENTRIES = %w[egress-edge-b1].freeze
  BAD_UPDATE_RAW_PAYLOAD = (HEALTHY_EGRESS_ENTRIES + [SYNTHETIC_BAD_UPDATE_ENTRY]).freeze

  # 构造器真正产出、并被 Config 缓存后对外服务的白名单对象。
  class ServingWhitelist
    attr_reader :entries, :builder_tag

    def initialize(entries, builder_tag:)
      @entries = entries.freeze
      @builder_tag = builder_tag
    end

    def fingerprint
      Digest::SHA256.hexdigest(entries.join("|"))[0, 12]
    end

    def allows?(entry)
      entries.include?(entry)
    end

    def evidence(source:, access_path:)
      {
        section: nil, # 由调用方填充
        setting: "whitelist",
        source: source,
        access_path: access_path,
        object_class: self.class.name,
        object_id: object_id,
        fingerprint: fingerprint,
        builder_tag: builder_tag,
        entry_count: entries.size,
        entries: entries.map(&:to_s),
        live_check: {
          "allows_known_good_entry": allows?(entries.first),
          "rejects_unknown_entry": !allows?("not-in-whitelist-zzz")
        }
      }
    end
  end

  # 白名单构造器：把原始条目数组规范化为 ServingWhitelist；
  # 遇到故障条目时抛出带原始值的 Ruby 构造异常（模拟线上现象）。
  class WhitelistBuilder
    class ConstructionError < ArgumentError
    end

    def self.build(raw, section:)
      normalized = Array(raw).map { |entry| normalize_entry(entry, section: section) }
      ServingWhitelist.new(normalized, builder_tag: "WhitelistBuilder##{section}")
    end

    def self.normalize_entry(entry, section:)
      text = entry.to_s
      if faulty_entry?(text)
        raise ConstructionError,
              "whitelist constructor rejected #{section} entry: #{text.inspect} " \
              "(WhitelistBuilder.normalize_entry)"
      end
      text
    end

    def self.faulty_entry?(text)
      text.include?("secret-marker") ||
        text.match?(/wl-(?:entry|update)-[0-9a-f]{8}/i)
    end
  end

  # 构造轨迹：每次同名 whitelist 构造都记录实际调用栈推导出的阶段与真实代码点，
  # 而不是由构造器自己声明阶段（同一个构造器 proc 会被两条生命周期复用）。
  module ConstructionTrace
    module_function

    def reset!
      @events = []
    end

    def events
      (@events ||= []).dup
    end

    def trace(section:, setting:, raw:)
      site = CallSite.locate(caller_locations)
      event = {
        seq: events.size + 1,
        section: section,
        setting: setting.to_s,
        raw_entry_count: Array(raw).size,
        phase: site[:phase],
        site_file: site[:repo_path],
        site_line: site[:line],
        site_method: site[:label],
        outcome: "started"
      }
      @events << event

      begin
        value = yield
        event[:outcome] = "constructed"
        event[:result_class] = value.class.name
        event[:result_fingerprint] = value.fingerprint if value.respond_to?(:fingerprint)
        value
      rescue StandardError => error
        event[:outcome] = "raised"
        event[:error_class] = error.class.name
        event[:localization] = Localization.from_exception(error)
        raise
      end
    end
  end

  # 从调用栈/异常栈中定位 dry-configurable 的真实构造调用点，并映射到构造阶段。
  module CallSite
    module_function

    DRY_FRAME = %r{/dry/configurable/(?<file>setting|config)\.rb$}

    def locate(locations)
      frame = locations&.find { |location| dry_frame?(location) }
      return unknown_site unless frame

      build_site(frame)
    end

    def from_backtrace(backtrace_locations)
      frame = backtrace_locations&.find { |location| dry_frame?(location) }
      return nil unless frame

      build_site(frame)
    end

    def dry_frame?(location)
      location.path && location.path.match?(DRY_FRAME)
    end

    def frame_method_label(frame)
      label = frame.label.to_s
      label.include?("#") ? label.split("#", 2).last : label
    end

    def build_site(frame)
      match = frame.path.match(DRY_FRAME)
      file = "lib/dry/configurable/#{match[:file]}.rb"
      label = frame_method_label(frame)
      phase =
        if match[:file] == "setting" && label == "to_value"
          "default_construction"
        elsif match[:file] == "config" && label == "[]="
          "explicit_update"
        else
          "other_#{match[:file]}_#{label}"
        end

      {
        phase: phase,
        repo_path: file,
        line: frame.lineno,
        label: label,
        absolute_path: frame.path,
        canonical: Localization.canonical_for(phase)
      }
    end

    def unknown_site
      { phase: "unknown", repo_path: nil, line: nil, label: nil, absolute_path: nil, canonical: nil }
    end
  end

  # 两个真实定位点的稳定参照（以本种子 1eef086 的行号为准；运行时还会记录观测行号）。
  module Localization
    CANONICAL = {
      "default_construction" => {
        file: "lib/dry/configurable/setting.rb",
        line: 76,
        method: "Dry::Configurable::Setting#to_value",
        expression: "value = constructor.(value)"
      },
      "explicit_update" => {
        file: "lib/dry/configurable/config.rb",
        line: 78,
        method: "Dry::Configurable::Config#[]=",
        expression: "_values[name] = setting.constructor.(value)"
      }
    }.freeze

    module_function

    def canonical_for(phase)
      CANONICAL[phase]
    end

    def from_exception(error)
      site = CallSite.from_backtrace(error.backtrace_locations)
      return nil unless site

      {
        phase: site[:phase],
        file: site[:repo_path],
        observed_line: site[:line],
        frame_label: site[:label],
        absolute_frame: "#{site[:absolute_path]}:#{site[:line]}:#{site[:label]}",
        canonical: site[:canonical],
        line_matches_canonical: site[:canonical].nil? || site[:line] == site[:canonical][:line]
      }
    end
  end

  # 工单脱敏：异常消息可能原样携带故障条目（甚至令牌形态的值）。
  # 所有写入 records/ 与工单文本的错误消息都必须先经过这里。
  module TicketRedactor
    GENERIC_RULES = [
      [/wl-(?:entry|update)-[0-9a-f]{8}-secret-marker/i, "[REDACTED:synthetic-whitelist-entry]"],
      [/(?<![A-Za-z0-9_-])[0-9a-f]{32,}(?![A-Za-z0-9])/i, "[REDACTED:hex-secret]"],
      [/("(?:token|secret|password|api[_-]?key)"\s*:\s*")([^"]+)(")/i, '\\1[REDACTED]\\3'],
      [/((?:token|secret|password|api[_-]?key)=)\S+/i, '\\1[REDACTED]']
    ].freeze

    module_function

    def redact(text)
      output = text.to_s
      [SYNTHETIC_BAD_DEFAULT_ENTRY, SYNTHETIC_BAD_UPDATE_ENTRY].each do |marker|
        fingerprint = Digest::SHA256.hexdigest(marker)[0, 8]
        output = output.gsub(marker, "[REDACTED:fault-value:#{fingerprint}]")
      end
      GENERIC_RULES.each { |pattern, replacement| output = output.gsub(pattern, replacement) }
      output
    end

    def redact_object(object)
      case object
      when String then redact(object)
      when Hash then object.transform_values { |value| redact_object(value) }
      when Array then object.map { |value| redact_object(value) }
      else object
      end
    end

    def safe_ticket_text?(text)
      redacted = redact(text)
      !redacted.include?(SYNTHETIC_BAD_DEFAULT_ENTRY) &&
        !redacted.include?(SYNTHETIC_BAD_UPDATE_ENTRY)
    end
  end

  # 双嵌套小节服务。fault: :ingress_default 时，ingress 的默认原始名单含合成故障值，
  # 用于复现“启动默认构造失败”；不传 fault 时为全部健康的同一份配置。
  class EdgeService
    def self.build(fault: nil)
      # 先在方法作用域内准备好默认原始名单；DSL 块经 instance_exec 以 DSL 为 self
      # 执行，不能在块内直接调用本类方法，但局部变量会被闭包捕获。
      ingress_raw = ingress_default_raw(fault)
      egress_raw = HEALTHY_EGRESS_ENTRIES.dup

      Class.new do
        extend Dry::Configurable

        setting :ingress do
          setting :whitelist,
                   default: ingress_raw,
                   constructor: ->(raw) {
                     ConstructionTrace.trace(section: "ingress", setting: :whitelist, raw: raw) do
                       WhitelistBuilder.build(raw, section: "ingress")
                     end
                   }
        end

        setting :egress do
          setting :whitelist,
                   default: egress_raw,
                   constructor: ->(raw) {
                     ConstructionTrace.trace(section: "egress", setting: :whitelist, raw: raw) do
                       WhitelistBuilder.build(raw, section: "egress")
                     end
                   }
        end
      end
    end

    def self.canonical
      @canonical ||= build
    end

    def self.ingress_default_raw(fault)
      raw = HEALTHY_INGRESS_ENTRIES.dup
      raw << SYNTHETIC_BAD_DEFAULT_ENTRY if fault == :ingress_default
      raw
    end

    # 内省两个同名 Setting 对象及其构造器的声明位置（值班表“真实路径”对照用）。
    def self.declaration_index(klass = canonical)
      %w[ingress egress].each_with_object({}) do |section, index|
        nested_setting = klass.settings[section.to_sym]
        leaf = nested_setting.children[:whitelist]
        constructor_file, constructor_line = leaf.constructor.source_location
        index[section] = {
          section: section,
          section_setting_name: nested_setting.name.to_s,
          same_name_leaf: leaf.name.to_s,
          constructor_class: leaf.constructor.class.name,
          constructor_source_path: repo_relative(constructor_file),
          constructor_source_line: constructor_line,
          default_values: Array(leaf.default)
        }
      end
    end

    def self.repo_relative(path)
      return path unless path

      marker = "/diagnosis/lib/"
      if (index = path.index(marker))
        "diagnosis/lib/#{File.basename(path)}"
      elsif path.start_with?(REPO_ROOT.to_s)
        Pathname.new(path).relative_path_from(REPO_ROOT).to_s
      else
        path
      end
    end
  end
end
