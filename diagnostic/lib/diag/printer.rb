# frozen_string_literal: true

module Diag
  # Human-readable per-scenario evidence printed to the console/log. The
  # machine-readable JSON is the source for the aggregated Markdown report.
  class Printer
    def initialize(result)
      @r = result
    end

    def to_text
      return fatal_text if @r[:fatal_error]

      lines = []
      lines << "=" * 78
      lines << @r[:scenario_title]
      lines << "=" * 78
      lines << "启动配置: #{@r[:scenario_startup]}"
      lines << ""
      lines << "-- Railtie 插入条件核对 --"
      ri = @r[:railtie_insertion]
      lines << "  RequestStore #{ri[:gem_version]} from #{ri[:gem_lib_path]}"
      lines << "  Railtie initializer: #{ri[:initializer_name]} @ #{ri[:initializer_source_location]&.join(":")}"
      lines << "  ActionDispatch.const_defined?(:RequestId)=#{ri[:condition_request_id_defined]} " \
              "=> 执行 #{ri[:condition_branch_taken]}"
      lines << "  Railtie registered in Rails::Railtie.railties=#{ri[:railie_registered]}"
      lines << ""
      lines << "-- 登记台账（按调用记录顺序，含来源） --"
      @r[:registration_ledger].each do |reg|
        src = reg[:source]
        stage = reg[:stage]
        gen = reg[:generation] ? " gen=#{reg[:generation]}" : ""
        caller = "#{File.basename(reg[:caller][:file])}:#{reg[:caller][:line]}"
        lines << format("  %-7s %-58s -> %s/%s%s [%s]",
                        reg[:reg_id],
                        "#{reg[:method]}(#{reg[:args].join(", ")})",
                        src, stage, gen, caller)
      end
      lines << ""
      lines << "-- 最终生效的 Rack 栈（外层 -> 内层 = 运行时进入顺序） --"
      @r[:final_stack].each do |entry|
        tag =
          if entry[:name] == "RequestStore::Middleware" && entry[:source]
            "  <RS #{entry[:source][:reg_id]} #{entry[:source][:source]}/#{entry[:source][:stage]}" \
              "#{entry[:source][:generation] ? "/g#{entry[:source][:generation]}" : ""}>"
          elsif entry[:name] == "Host::RequestStateReader"
            "  <HOST custom reader>"
          else
            ""
          end
        lines << format("  %2d. %-52s%s", entry[:position], entry[:name], tag)
      end
      lines << ""
      @r[:requests].each do |req|
        lines << "-- 请求[#{req[:label]}] #{req[:path]} -> HTTP #{req[:status]} (#{req[:duration_ms]}ms) --"
        lines << "  响应体:"
        req[:response_body].each_line { |line| lines << "    | #{line.chomp}" }
        lines << "  RequestStore::Middleware 运行时调用顺序:"
        if req[:rs_calls].empty?
          lines << "    (无)"
        end
        req[:rs_calls].sort_by { |c| c[:rs_order_within_request] }.each do |call|
          src = call[:source] || {}
          gen = src[:generation] ? "/g#{src[:generation]}" : ""
          after =
            if call[:outcome] == "raised"
              "ensure后(active=#{call[:state_after_original_ensure_active]},marker=#{call[:state_after_original_ensure_marker].inspect})"
            else
              "body关闭前(active=#{call[:exit_active_before_body_close]},marker=#{call[:exit_marker_before_body_close].inspect})"
            end
          lines << "    ##{call[:rs_order_within_request]} instance=#{call[:instance_id]} " \
                   "pos=#{call[:position]} #{src[:source]}/#{src[:stage]}#{gen} outcome=#{call[:outcome]} " \
                   "enter(active=#{call[:enter_active]},marker=#{call[:enter_marker].inspect}) #{after}"
        end
        reader_events = req[:events].select { |e| e[:layer] == "host.custom_request_state_reader" }
        reader_events.each do |ev|
          lines << "  定制中间件[RequestStateReader] #{ev[:point]}: active=#{ev[:rs_active]} marker=#{ev[:marker].inspect}"
        end
        error_read = req[:events].find { |e| e[:layer] == "host.errors_controller" }
        if error_read
          lines << "  ★ 宿主错误页实际读取: marker=#{error_read[:marker].inspect} active=#{error_read[:active]} " \
                   "exception=#{error_read[:exception_class]}"
        end
        lines << ""
      end
      lines << "-- 自动核对 --"
      @r[:checks][:items].each do |check|
        lines << "  [#{check[:passed] ? "PASS" : "FAIL"}] #{check[:id]}#{check[:detail] ? " (#{check[:detail]})" : ""}"
      end
      lines << ""
      lines << "结论: #{@r[:scenario_title]}"
      lines << "  #{@r[:scenario_startup]}"
      lines << "  切换依据: #{Diag::SCENARIOS[@r[:scenario_id]][:switching_basis]}"
      lines.join("\n")
    end

    def fatal_text
      [
        "=" * 78,
        "SCENARIO #{@r[:scenario_id]} FAILED TO RUN",
        "=" * 78,
        "#{@r[:fatal_error]}",
        @r[:backtrace]&.first(20)&.join("\n")
      ].compact.join("\n")
    end
  end
end
