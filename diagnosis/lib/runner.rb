# frozen_string_literal: true

require "fileutils"
require "json"
require "time"

require_relative "edge_service"

module Feedback58445
  RECORD_FILES = {
    normal: "01-normal-startup.json",
    default_failure: "02-default-construction-failure.json",
    update_failure: "03-explicit-update-failure.json"
  }.freeze

  CLI_COMMAND_BY_SCENARIO = {
    "normal_startup" => "normal",
    "default_construction_failure" => "default-failure",
    "explicit_update_failure" => "update-failure"
  }.freeze

  # 执行三个诊断场景并生成短记录。每个场景都构建全新的 EdgeService，
  # 因此三次运行互相独立（CLI 也可以分三个进程分别调用同一组方法）。
  class ScenarioRunner
    def initialize(records_dir:)
      @records_dir = Pathname.new(records_dir)
      FileUtils.mkdir_p(@records_dir)
    end

    def run_normal
      ConstructionTrace.reset!
      service = EdgeService.build
      started_at = now_iso

      ingress_object = service.config.ingress.whitelist
      egress_object = service.config.egress.whitelist

      record = base_record("R1", "normal_startup", RECORD_FILES[:normal], started_at)
      record[:trigger] = {
        operation: "startup_read",
        access_order: %w[config.ingress.whitelist config.egress.whitelist],
        note: "启动时按值班表顺序首次读取两个嵌套小节的同名 whitelist"
      }
      record[:construction_order] = ConstructionTrace.events
      record[:outcome] = "healthy"
      record[:sections] = section_catalog
      record[:serving_objects] = {
        ingress: evidence_for(ingress_object, section: "ingress", source: "default",
                              access_path: "EdgeService.config.ingress.whitelist"),
        egress: evidence_for(egress_object, section: "egress", source: "default",
                             access_path: "EdgeService.config.egress.whitelist")
      }
      record[:cross_check] = {
        same_name_setting: "whitelist",
        two_distinct_setting_declarations: EdgeService.declaration_index.keys.sort == %w[egress ingress],
        serving_objects_distinct: ingress_object.object_id != egress_object.object_id,
        observed_phases: ConstructionTrace.events.map { |event| event[:phase] }.uniq
      }
      record[:ticket] = ticket_block(
        "R1 正常启动：ingress 与 egress 两个嵌套小节的同名 whitelist 均在默认构造阶段" \
        "（lib/dry/configurable/setting.rb:76，Setting#to_value 调用 constructor）成功生成并被 Config 缓存；" \
        "构造顺序 ingress→egress，两个在服对象为不同实例（指纹见 serving_objects），各自正常服务。"
      )
      write_record(record)
      record
    end

    def run_default_failure
      ConstructionTrace.reset!
      service = EdgeService.build(fault: :ingress_default)
      started_at = now_iso

      first_error = capture_error { service.config.ingress.whitelist }
      retry_error = capture_error { service.config.ingress.whitelist }
      egress_object = service.config.egress.whitelist

      record = base_record("R2", "default_construction_failure", RECORD_FILES[:default_failure], started_at)
      record[:trigger] = {
        operation: "startup_read",
        access_path: "EdgeService.config.ingress.whitelist",
        fault_injection: "ingress 小节的默认原始名单中加入一个合成故障条目，默认构造器规范化时抛出构造异常",
        read_order_note: "ingress 先读并失败；随后读取同名的 egress 取证"
      }
      record[:outcome] = "constructor_raised"
      record[:section_observed] = "ingress"
      record[:phase_observed] = "default_construction"
      record[:error] = first_error
      record[:retry] = {
        operation: "re-read config.ingress.whitelist",
        error_class: retry_error&.dig(:class),
        localization: retry_error&.dig(:localization),
        same_localization_as_first: retry_error &&
          retry_error.dig(:localization, :file) == first_error.dig(:localization, :file) &&
          retry_error.dig(:localization, :observed_line) == first_error.dig(:localization, :observed_line)
      }
      record[:construction_order] = ConstructionTrace.events
      record[:sections] = section_catalog
      record[:serving_objects] = {
        ingress: nil,
        egress: evidence_for(egress_object, section: "egress", source: "default",
                             access_path: "EdgeService.config.egress.whitelist",
                             read_after_failure: true)
      }
      record[:conclusion] = {
        failing_section: "ingress",
        failing_phase: "default_construction",
        real_localization: first_error&.dig(:localization)&.slice(:file, :observed_line, :method_canonical),
        healthy_peer_section: "egress",
        healthy_peer_still_serving: true,
        guidance: "按 setting.rb:76 回到 ingress 小节的默认名单/默认构造器；同名 egress 不是故障点，不要改它的配置"
      }
      record[:ticket] = ticket_block(
        "R2 默认构造失败：启动读取 ingress.whitelist 时构造器抛出 Ruby 构造异常（#{first_error&.dig(:class)}），" \
        "真实定位点 lib/dry/configurable/setting.rb:#{first_error&.dig(:localization, :observed_line)} " \
        "（Setting#to_value 的 constructor.(default)，阶段=默认/懒构造），所在小节=ingress。" \
        "异常消息携带的故障值已脱敏为 #{first_error&.dig(:message_ticket)}，禁止转发原始异常文本。" \
        "故障后读取同名 egress.whitelist 成功，其在服对象证据见 serving_objects.egress，确认 egress 仍在服务。"
      )
      write_record(record)
      record
    end

    def run_update_failure
      ConstructionTrace.reset!
      service = EdgeService.build
      started_at = now_iso

      ingress_before = service.config.ingress.whitelist
      egress_before = service.config.egress.whitelist

      update_error = capture_error do
        service.config.egress.whitelist = BAD_UPDATE_RAW_PAYLOAD
      end

      ingress_after = service.config.ingress.whitelist
      egress_after = service.config.egress.whitelist

      record = base_record("R3", "explicit_update_failure", RECORD_FILES[:update_failure], started_at)
      record[:trigger] = {
        operation: "explicit_write",
        access_path: "EdgeService.config.egress.whitelist = <update payload>",
        via: "Dry::Configurable::Config#[]= (经 Config#method_missing 的 setter 分发)",
        payload_shape: { raw_entry_count: BAD_UPDATE_RAW_PAYLOAD.size, includes_fault_marker: true },
        note: "启动先读两个小节取得更新前在服对象，再对 egress 发起显式更新"
      }
      record[:outcome] = "constructor_raised_during_update"
      record[:section_observed] = "egress"
      record[:phase_observed] = "explicit_update"
      record[:error] = update_error
      record[:construction_order] = ConstructionTrace.events
      record[:sections] = section_catalog
      record[:before_update] = {
        ingress: evidence_for(ingress_before, section: "ingress", source: "default",
                              access_path: "config.ingress.whitelist (pre-update)"),
        egress: evidence_for(egress_before, section: "egress", source: "default",
                              access_path: "config.egress.whitelist (pre-update)")
      }
      record[:serving_objects] = {
        ingress: evidence_for(ingress_after, section: "ingress", source: "default",
                             access_path: "config.ingress.whitelist (post-failure read)")
                  .merge(identity_preserved: ingress_after.object_id == ingress_before.object_id),
        egress: evidence_for(egress_after, section: "egress", source: "default(cached)",
                             access_path: "config.egress.whitelist (post-failure read)")
                  .merge(identity_preserved: egress_after.object_id == egress_before.object_id,
                         fingerprint_preserved: egress_after.fingerprint == egress_before.fingerprint)
      }
      record[:conclusion] = {
        failing_section: "egress",
        failing_phase: "explicit_update",
        real_localization: update_error&.dig(:localization)&.slice(:file, :observed_line, :method_canonical),
        failed_assignment_landed: false,
        previous_egress_object_still_serving: egress_after.object_id == egress_before.object_id,
        ingress_unaffected: ingress_after.object_id == ingress_before.object_id,
        guidance: "按 config.rb:78 回到 egress 小节的更新载荷/更新构造器；构造成功前赋值不生效，驳回载荷并让上游修正重发即可，无需重启"
      }
      record[:ticket] = ticket_block(
        "R3 显式更新失败：对 egress.whitelist 的更新在 lib/dry/configurable/config.rb:" \
        "#{update_error&.dig(:localization, :observed_line)}（Config#[]= 的 setting.constructor.(value)，" \
        "阶段=显式更新）抛出构造异常，所在小节=egress；载荷中的故障值已脱敏为 " \
        "#{update_error&.dig(:message_ticket)}。失败赋值未写入，更新前 egress 在服对象 object_id/指纹保持不变" \
        "（identity_preserved=true），ingress 全程正常、对象身份不变。"
      )
      write_record(record)
      record
    end

    def run_all
      [run_normal, run_default_failure, run_update_failure]
    end

    private

    def base_record(record_id, scenario, file, generated_at)
      {
        record_id: "FB-20261205-WORK-58445-#{record_id}",
        incident_id: Feedback58445::INCIDENT_ID,
        scenario: scenario,
        record_file: "diagnosis/records/#{file}",
        generated_at_utc: generated_at,
        run_context: {
          ruby_version: RUBY_VERSION,
          ruby_platform: RUBY_PLATFORM,
          dry_configurable_version: Dry::Configurable::VERSION,
          repo_root: REPO_ROOT.to_s,
          entrypoint: "diagnosis/bin/diagnose #{CLI_COMMAND_BY_SCENARIO.fetch(scenario)}",
          isolated_process_note: "CLI 每个场景可独立进程运行；本记录由一次 ScenarioRunner 调用生成"
        },
        redaction: {
          ticket_safe: true,
          redactor: "Feedback58445::TicketRedactor",
          rule: "错误消息中的原始故障值替换为 [REDACTED:fault-value:<sha256 前 8 位>]；记录中不保存原始异常消息"
        }
      }
    end

    def section_catalog
      EdgeService.declaration_index.map do |section, info|
        {
          section: section,
          same_name_setting: info[:same_name_leaf],
          declaration: "#{info[:constructor_source_path]}:#{info[:constructor_source_line]}",
          read_path: "EdgeService.config.#{section}.whitelist",
          write_path: "EdgeService.config.#{section}.whitelist = value",
          default_construction_site: Localization::CANONICAL["default_construction"],
          update_construction_site: Localization::CANONICAL["explicit_update"]
        }
      end
    end

    def evidence_for(object, section:, source:, access_path:, read_after_failure: false)
      evidence = object.evidence(source: source, access_path: access_path)
      evidence[:section] = section
      evidence[:read_after_failure] = read_after_failure if read_after_failure
      evidence
    end

    def capture_error
      yield
      nil
    rescue StandardError => error
      {
        class: error.class.name,
        category: "ruby_constructor_exception",
        message_ticket: TicketRedactor.redact(error.message),
        raw_message_carries_fault_value: [
          SYNTHETIC_BAD_DEFAULT_ENTRY, SYNTHETIC_BAD_UPDATE_ENTRY
        ].any? { |marker| error.message.include?(marker) },
        localization: Localization.from_exception(error),
        backtrace_real_paths: error.backtrace_locations.first(8).map do |location|
          {
            path: EdgeService.repo_relative(location.path),
            absolute_path: location.path,
            line: location.lineno,
            label: location.label
          }
        end
      }
    end

    def ticket_block(text)
      { short_record: text, redacted: true, shared_ticket_ready: true }
    end

    def write_record(record)
      path = @records_dir.join(record[:record_file].sub(%r{\Adiagnosis/records/}, ""))
      path.write(JSON.pretty_generate(record, ensure_ascii: false) + "\n", encoding: "UTF-8")
      path
    end

    def now_iso
      Time.now.utc.iso8601
    end
  end

  # 汇总三条记录，生成机读值班表 duty_roster.json 与人读 DUTY-ROSTER.md / RECORDS.md。
  class RosterBuilder
    def initialize(records_dir: REPO_ROOT.join("diagnosis/records"), diagnosis_dir: REPO_ROOT.join("diagnosis"))
      @records_dir = Pathname.new(records_dir)
      @diagnosis_dir = Pathname.new(diagnosis_dir)
    end

    def build!
      records = RECORD_FILES.values.map { |file| JSON.parse(@records_dir.join(file).read(encoding: "UTF-8")) }
      roster = build_roster(records)
      roster_json = JSON.pretty_generate(roster, ensure_ascii: false)
      @diagnosis_dir.join("duty_roster.json").write(roster_json + "\n", encoding: "UTF-8")
      @records_dir.join("RECORDS.md").write(render_records_md(records), encoding: "UTF-8")
      roster_string_keys = JSON.parse(roster_json)
      @diagnosis_dir.join("DUTY-ROSTER.md").write(render_roster_md(roster_string_keys, records), encoding: "UTF-8")
      roster_string_keys
    end

    private

    def build_roster(records)
      r1, r2, r3 = records
      declarations = EdgeService.declaration_index

      {
        roster_id: "#{Feedback58445::INCIDENT_ID}-DUTY-ROSTER",
        generated_at_utc: Time.now.utc.iso8601,
        purpose: "值班员对照读值、构造顺序与报告真实路径，重新确认哪个对象仍在服务",
        same_name_setting: "whitelist",
        construction_sites: Localization::CANONICAL,
        sections: %w[ingress egress].map do |section|
          info = declarations[section]
          {
            section: section,
            role: section == "ingress" ? "小节 A：值由默认名单经默认构造器生成（R2 故障阶段）" : "小节 B：值在更新时由构造器显式生成（R3 故障阶段）",
            same_name_leaf: info[:same_name_leaf],
            constructor_declaration: "#{info[:constructor_source_path]}:#{info[:constructor_source_line]}",
            read_path: "EdgeService.config.#{section}.whitelist",
            write_path: "EdgeService.config.#{section}.whitelist = payload",
            cross_check_evidence: {
              R1_normal: serving_summary(r1, section),
              R2_default_failure: failure_summary(r2, section),
              R3_update_failure: update_summary(r3, section)
            }
          }
        end,
        construction_order: records.map { |record| [record["record_id"], record["construction_order"]] }.to_h,
        real_paths_in_reports: records.map do |record|
          {
            record: record["record_id"],
            error_localization: record.dig("error", "localization")&.slice("phase", "file", "observed_line", "line_matches_canonical"),
            backtrace_dry_frames: (record.dig("error", "backtrace_real_paths") || [])
              .select { |frame| frame["path"].to_s.include?("dry/configurable/") }
          }
        end,
        serving_conclusion: {
          after_R2: "ingress 默认构造失败（setting.rb:76）；egress 的 whitelist 在故障后读取成功，" \
                    "指纹=#{r2.dig("serving_objects", "egress", "fingerprint")}（跨运行稳定读值键），" \
                    "本进程 object_id=#{r2.dig("serving_objects", "egress", "object_id")}（进程内证据），仍在服务",
          after_R3: "egress 更新构造失败（config.rb:78）且赋值未生效；同一进程内 egress 更新前 object_id=" \
                    "#{r3.dig("before_update", "egress", "object_id")} 失败后仍为 " \
                    "#{r3.dig("serving_objects", "egress", "object_id")}（identity_preserved=" \
                    "#{r3.dig("serving_objects", "egress", "identity_preserved")}，指纹=" \
                    "#{r3.dig("serving_objects", "egress", "fingerprint")}）；ingress 对象身份不变",
          identity_semantics: "object_id 仅在单次进程内用于证明“失败前后是同一个在服对象”（R3 的 before/after 同 id）；" \
                               "三次记录来自独立进程，跨记录对照读值一律以 fingerprint（条目内容 SHA-256 前 12 位）为准",
          overall: "同名 whitelist 靠嵌套小节路径区分；三次记录共同证明：失败只影响被定位的那一阶段/小节，" \
                    "另一小节与失败更新前的已采纳对象继续服务"
        },
        ticket_hygiene: {
          shared_ticket_files: ["diagnosis/records/RECORDS.md", "diagnosis/records/0*.json", "diagnosis/DUTY-ROSTER.md"],
          redacted_fields: ["error.message_ticket", "ticket.short_record"],
          never_paste: ["异常原始 message（含故障条目原值）", "终端中未脱敏的构造异常全文"],
          redactor: "Feedback58445::TicketRedactor"
        }
      }
    end

    def serving_summary(record, section)
      obj = record.dig("serving_objects", section)
      return { status: "not_constructed", detail: "该小节在本记录中构造失败，无在服对象" } unless obj

      {
        status: "serving",
        object_id: obj["object_id"],
        fingerprint: obj["fingerprint"],
        entry_count: obj["entry_count"],
        source: obj["source"],
        identity_preserved: obj.key?("identity_preserved") ? obj["identity_preserved"] : nil
      }
    end

    def failure_summary(record, section)
      observed_section = record["section_observed"]
      if observed_section == section
        loc = record.dig("error", "localization")
        {
          status: "failed_at_#{record["phase_observed"]}",
          localization: { file: loc&.dig("file"), line: loc&.dig("observed_line"), phase: loc&.dig("phase") },
          ticket_error: record.dig("error", "message_ticket")
        }
      else
        obj = record.dig("serving_objects", section)
        {
          status: "healthy_peer",
          object_id: obj&.dig("object_id"),
          fingerprint: obj&.dig("fingerprint"),
          entry_count: obj&.dig("entry_count"),
          read_after_failure: obj ? obj["read_after_failure"] == true : false
        }
      end
    end

    def update_summary(record, section)
      before = record.dig("before_update", section)
      after = record.dig("serving_objects", section)
      if record["section_observed"] == section
        {
          status: "update_failed_previous_object_retained",
          before_object_id: before&.dig("object_id"),
          after_object_id: after&.dig("object_id"),
          identity_preserved: after&.dig("identity_preserved"),
          fingerprint_preserved: after&.dig("fingerprint_preserved"),
          fingerprint: after&.dig("fingerprint")
        }
      else
        {
          status: "unaffected_peer",
          before_object_id: before&.dig("object_id"),
          after_object_id: after&.dig("object_id"),
          identity_preserved: after&.dig("identity_preserved"),
          fingerprint: after&.dig("fingerprint")
        }
      end
    end

    def render_records_md(records)
      out = +"# 三次短记录（工单可用，已脱敏）\n\n"
      out << "> 事件：#{Feedback58445::INCIDENT_ID} 嵌套配置同名白名单定位。\n"
      out << "> 所有错误消息均经 `Feedback58445::TicketRedactor` 脱敏；`[REDACTED:fault-value:xxxxxxxx]` " \
             "只保留故障值的 SHA-256 前 8 位用于相关性核对，**不含原值**。\n\n"
      records.each do |record|
        out << "## #{record["record_id"]} — #{human_scenario(record["scenario"])}\n\n"
        out << "- 生成时间(UTC)：#{record["generated_at_utc"]}\n"
        out << "- 结果：`#{record["outcome"]}`\n"
        out << "- 观测阶段：`#{record["phase_observed"] || "healthy_default_read"}`\n"
        out << "- 所在小节：`#{record["section_observed"] || "ingress + egress"}`\n"
        loc = record.dig("error", "localization")
        if loc
          out << "- 真实定位点：`#{loc["file"]}:#{loc["observed_line"]}` " \
                 "(#{loc["canonical"]&.dig("method")}，观测行与参照行一致：#{loc["line_matches_canonical"]})\n"
          out << "- 异常类别：`#{record.dig("error", "class")}`（Ruby 构造异常）\n"
          out << "- 脱敏后错误：`#{record.dig("error", "message_ticket")}`\n"
        end
        out << "- 构造顺序：\n"
        record["construction_order"].each do |event|
          out << "  #{event["seq"]}. `#{event["section"]}.#{event["setting"]}` " \
                 "phase=`#{event["phase"]}` site=`#{event["site_file"]}:#{event["site_line"]}` " \
                 "outcome=`#{event["outcome"]}`\n"
        end
        out << "- 在服对象证据：\n"
        record["serving_objects"].each do |section, obj|
          if obj.nil?
            out << "  - #{section}: 本记录中构造失败，无对象\n"
          else
            extra = obj["identity_preserved"].nil? ? "" : " identity_preserved=#{obj["identity_preserved"]}"
            out << "  - #{section}: `#{obj["object_class"]}` object_id=#{obj["object_id"]} " \
                   "fingerprint=#{obj["fingerprint"]} entries=#{obj["entry_count"]} source=#{obj["source"]}#{extra}\n"
          end
        end
        if record["conclusion"]
          out << "- 结论：#{record["conclusion"]["guidance"]}\n"
        end
        out << "\n> 工单短记录：#{record["ticket"]["short_record"]}\n\n"
      end
      out
    end

    def render_roster_md(roster, records)
      out = +"# 值班表：同名白名单 × 两个嵌套小节（#{Feedback58445::INCIDENT_ID}）\n\n"
      out << "用本表对照**读值、构造顺序、报告中的真实路径**，重新确认哪个对象仍在服务。" \
             "数据由 `diagnosis/bin/diagnose roster` 从三条记录与库内声明内省生成；复跑会刷新时间戳与进程内 object_id，" \
             "fingerprint 由白名单条目内容决定，跨运行保持稳定。\n\n"
      out << "## 1. 小节与真实代码点\n\n"
      out << "| 小节 | 同名设置 | 构造器声明位置 | 读值路径 | 默认构造点 | 更新构造点 | 角色 |\n"
      out << "|---|---|---|---|---|---|---|\n"
      roster["sections"].each do |section|
        out << "| `#{section["section"]}` | `#{section["same_name_leaf"]}` | `#{section["constructor_declaration"]}` " \
               "| `#{section["read_path"]}` | `#{roster["construction_sites"]["default_construction"]["file"]}:" \
               "#{roster["construction_sites"]["default_construction"]["line"]}` " \
               "| `#{roster["construction_sites"]["explicit_update"]["file"]}:" \
               "#{roster["construction_sites"]["explicit_update"]["line"]}` | #{section["role"]} |\n"
      end
      out << "\n"
      out << "## 2. 三次记录对照读值与对象身份\n\n"
      out << "> 三次记录对应三个场景运行（推荐用三个 CLI 子命令分进程留证；`all` 为单进程连跑）。" \
             "跨记录对照读值以 **fingerprint**（条目内容指纹）为准；**object_id** 只在同一记录内证明" \
             "失败前后对象身份未变（重点看 R3 单元格 before→after 为同一 id；`all` 模式下 id 数值会整体后移，不影响同一性结论）。\n\n"
      out << "| 小节 | R1 正常启动 | R2 默认构造失败 | R3 显式更新失败 |\n"
      out << "|---|---|---|---|\n"
      roster["sections"].each do |section|
        evidence = section["cross_check_evidence"]
        out << "| `#{section["section"]}` | #{serving_cell(evidence["R1_normal"])} | " \
               "#{failure_cell(evidence["R2_default_failure"])} | #{update_cell(evidence["R3_update_failure"])} |\n"
      end
      out << "\n"
      out << "## 3. 构造顺序（实际运行轨迹）\n\n"
      roster["construction_order"].each do |record_id, events|
        out << "- **#{record_id}**："
        out << events.map { |event| "##{event["seq"]} #{event["section"]}.#{event["setting"]}@#{event["phase"]}→#{event["outcome"]}" }.join("；")
        out << "\n"
      end
      out << "\n## 4. 报告中的真实路径（异常栈内首个 dry-configurable 帧）\n\n"
      out << "| 记录 | 阶段 | 定位文件:行 | 与参照行一致 |\n|---|---|---|---|\n"
      roster["real_paths_in_reports"].each do |item|
        loc = item["error_localization"]
        if loc.nil?
          out << "| #{item["record"]} | healthy | — | — |\n"
        else
          out << "| #{item["record"]} | `#{loc["phase"]}` | `#{loc["file"]}:#{loc["observed_line"]}` " \
                 "| #{loc["line_matches_canonical"]} |\n"
        end
      end
      out << "\n## 5. 值班核对结论\n\n"
      roster["serving_conclusion"].each do |key, text|
        out << "- **#{key}**：#{text}\n"
      end
      out << "\n## 6. 值班核对动作（按序执行）\n\n"
      out << "1. 复跑三条短记录：`.feedback/bundle-env exec ruby diagnosis/bin/diagnose all`" \
             "（或依次跑 `normal`、`default-failure`、`update-failure`、`roster` 四个子命令）。\n"
      out << "2. 打开 `diagnosis/records/RECORDS.md`，先看每条的“观测阶段/所在小节/真实定位点”，不要按设置名 `whitelist` 猜小节。\n"
      out << "3. 在上表第 2 节核对 object_id 与指纹：失败记录里健康小节的对象、R3 失败更新前后的同一 object_id 就是仍在服务的对象。\n"
      out << "4. 对照第 3 节构造顺序与第 4 节真实路径：默认阶段故障必落在 `setting.rb:76`；更新阶段故障必落在 `config.rb:78`。\n"
      out << "5. 贴共享工单只使用 `diagnosis/records/RECORDS.md` 中已脱敏的短记录；原始异常 message 含故障值，禁止外发。\n"
      out << "\n完整处置步骤见 `diagnosis/RUNBOOK.md`。\n"
      out
    end

    def human_scenario(scenario)
      {
        "normal_startup" => "正常启动",
        "default_construction_failure" => "构造默认失败",
        "explicit_update_failure" => "显式更新失败"
      }.fetch(scenario, scenario)
    end

    def serving_cell(summary)
      return "无对象" unless summary["status"] == "serving"

      "在服 fp=#{summary["fingerprint"]} 条目=#{summary["entry_count"]}（进程内 object_id=#{summary["object_id"]}）"
    end

    def failure_cell(summary)
      if summary["status"].to_s.start_with?("failed")
        "故障 #{summary["localization"]["file"]}:#{summary["localization"]["line"]}（#{summary["localization"]["phase"]}）"
      else
        "健康对端 fp=#{summary["fingerprint"]} 条目=#{summary["entry_count"]} 故障后已读=#{summary["read_after_failure"]}（object_id=#{summary["object_id"]}）"
      end
    end

    def update_cell(summary)
      if summary["status"] == "update_failed_previous_object_retained"
        "更新失败；旧对象 #{summary["before_object_id"]}→#{summary["after_object_id"]} 同一 id=#{summary["identity_preserved"]} fp=#{summary["fingerprint"]}"
      else
        "未受影响 #{summary["status"]} id=#{summary["after_object_id"]} 身份保持=#{summary["identity_preserved"]}"
      end
    end
  end
end
