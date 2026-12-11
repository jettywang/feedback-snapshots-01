# frozen_string_literal: true
#
# End-to-end acceptance for the per-entry-point DRb load-limit fix.
#
# Topology (all inside one disposable Linux lab container):
#   * drb_scenario_server.rb is a SEPARATE long-lived Ruby process (fixed PID)
#     hosting two DRb services on two independent 127.0.0.1 ports:
#       - report : target large-report entry, limit adjusted at runtime
#       - ops    : independent route that must stay isolated
#   * this driver is a client-only process (it never starts a DRb server, so
#     every DRbObject call goes over a real TCP connection instead of the
#     same-process DRb.here? fast path).
#   * 16 client threads hit both routes behind a start barrier and every call
#     is logged with the service identity reported by the server.
#
# Exit status is 0 only when every acceptance check passes.  Structured
# evidence is written next to this script:
#   acceptance/run-records.jsonl   - one identity record per client call
#   acceptance/acceptance-result.json - full check report + event trace

require "json"
require "open3"
require "socket"
require "thread"
require "rbconfig"

LIB_DIR = ENV.fetch("DRB_LIB_DIR", File.expand_path("../lib", __dir__))
require File.join(LIB_DIR, "drb", "drb")

HERE = __dir__
RECORDS_PATH = File.join(HERE, "run-records.jsonl")
RESULT_PATH = File.join(HERE, "acceptance-result.json")
SERVER_SCRIPT = File.join(HERE, "drb_scenario_server.rb")

CONCURRENCY = 16
REPORT_INITIAL_LIMIT = 16 * 1024 * 1024
OPS_INITIAL_LIMIT = 4 * 1024 * 1024
TARGET_TIGHT_LIMIT = 2048
GLOBAL_TINY_LIMIT = 64
SMALL_BYTES = 96
OVERSIZE_BYTES = 8192
BIG_REPORT_BYTES = 2 * 1024 * 1024
SLOW_STREAM_BYTES = 1024 * 1024
RSS_BUDGET_BYTES = 20 * 1024 * 1024

checks = []
@checks = checks
def check(name, passed, detail = {})
  @checks << { name: name, passed: !!passed, detail: detail }
  puts "CHECK #{passed ? "PASS" : "FAIL"} #{name} #{JSON.generate(detail)}" if ENV["VERBOSE_CHECKS"]
  passed
end

def now_monotonic
  Process.clock_gettime(Process::CLOCK_MONOTONIC)
end

def rss_kb(pid)
  status = File.read("/proc/#{pid}/status")
  out = {}
  status.each_line do |line|
    if line.start_with?("VmRSS:", "VmHWM:")
      key, value = line.split(":", 2)
      out[key.strip] = value.strip.split.first.to_i # kB
    end
  end
  out
rescue Errno::ENOENT
  {}
end

# ---- spawn the fixed-PID two-service server -------------------------------
server_env = ENV.to_h.merge("DRB_LIB_DIR" => LIB_DIR, "BIG_HOLD_SECONDS" => "1.4")
stdin, stdout, wait_thr = Open3.popen2(server_env, RbConfig.ruby, SERVER_SCRIPT)
@stdin = stdin
server_pid = wait_thr.pid
events = Queue.new
@events = events
event_trace = []
reader = Thread.new do
  while (line = stdout.gets)
    line = line.strip
    next if line.empty?
    begin
      event = JSON.parse(line)
      event_trace << event
      events << event
    rescue JSON::ParserError
      events << { "event" => "raw", "line" => line }
    end
  end
  events << { "event" => "__stdout_eof__" }
end

def wait_event(type, timeout: 20, &predicate)
  deadline = now_monotonic + timeout
  loop do
    remaining = deadline - now_monotonic
    raise "timed out waiting for event #{type}" if remaining <= 0
    event = @events.pop(true) rescue nil
    if event.nil?
      sleep 0.01
      next
    end
    next unless event["event"] == type
    return event if predicate.nil? || predicate.call(event)
  end
end

def send_cmd(payload)
  @stdin.puts(JSON.generate(payload))
  @stdin.flush
end

records = []
@records = records
record_mutex = Mutex.new
@record_mutex = record_mutex

def add_record(records, mutex, row)
  mutex.synchronize { records << row }
end

def remote_call(uri, method, *args)
  stub = DRb::DRbObject.new_with_uri(uri)
  started = now_monotonic
  begin
    result = stub.__send__(method, *args)
    [true, result, (now_monotonic - started) * 1000, nil]
  rescue Exception => e # rubocop:disable Lint/RescueException
    [false, nil, (now_monotonic - started) * 1000, e]
  end
end

def record_call(peer, route, port, kind, uri, method, arg)
  ok, result, ms, error = remote_call(uri, method, arg)
  row = {
    "peer" => peer, "route" => route, "port" => port, "kind" => kind,
    "call" => method, "arg_bytes" => arg&.bytesize || 0,
    "ok" => ok, "ms" => ms.round(3),
  }
  if ok && result.is_a?(Hash)
    row["identity"] = result.slice("service", "port", "pid", "tag", "echo_bytes")
  elsif error
    row["error_class"] = error.class.name
    row["error_message"] = error.message.to_s
  end
  add_record(@records, @record_mutex, row)
  [row, ok, result, error]
end

fatal = nil
begin
  ready = wait_event("ready")
  srv_pid = ready["pid"]
  report_port = ready["report_port"]
  ops_port = ready["ops_port"]
  report_uri = ready["report_uri"]
  ops_uri = ready["ops_uri"]
  check("server_pid_reported", srv_pid == server_pid, { server_pid: server_pid, event_pid: srv_pid })
  check("two_distinct_ports", report_port != ops_port && report_port > 0 && ops_port > 0,
        { report_port: report_port, ops_port: ops_port })
  check("initial_limits_per_instance", ready["report_limit"] == REPORT_INITIAL_LIMIT &&
        ready["ops_limit"] == OPS_INITIAL_LIMIT,
        { report_limit: ready["report_limit"], ops_limit: ready["ops_limit"],
          class_default: ready["class_default"] })
  check("instance_scoped_accessor_present", ready["accessor_available"] == true,
        { accessor_available: ready["accessor_available"] })

  rss0 = rss_kb(srv_pid)
  sleep 0.2

  # Baseline identity calls on both routes over real TCP.
  base_report, ok_r, _ = record_call(-1, "report", report_port, "baseline", report_uri, :echo_bytes, "r" * SMALL_BYTES)
  base_ops, ok_o, _ = record_call(-1, "ops", ops_port, "baseline", ops_uri, :echo_bytes, "o" * SMALL_BYTES)
  check("baseline_report_identity", ok_r && base_report["identity"]["service"] == "report" &&
        base_report["identity"]["port"] == report_port && base_report["identity"]["pid"] == srv_pid,
        base_report.fetch("identity", {}))
  check("baseline_ops_identity", ok_o && base_ops["identity"]["service"] == "ops" &&
        base_ops["identity"]["port"] == ops_port && base_ops["identity"]["pid"] == srv_pid,
        base_ops.fetch("identity", {}))

  send_cmd("cmd" => "gc")
  wait_event("gc-done")
  rss_warm = rss_kb(srv_pid)

  # ---- Phase 1: a large report already admitted before adjustment ----------
  big_payload = "B" * BIG_REPORT_BYTES
  big_thread = Thread.new do
    remote_call(report_uri, :report_big, big_payload)
  end

  started_event = wait_event("report-started", timeout: 20) do |e|
    e["bytes"] == BIG_REPORT_BYTES
  end
  check("big_report_admitted_before_adjustment", started_event["pid"] == srv_pid,
        { bytes: started_event["bytes"], pid: started_event["pid"] })

  # ---- Phase 2: slow segmented wire stream admitted under the old limit ---
  msg = DRb::DRbMessage.new(DRb::DRbServer.make_config)
  slow_payload = "S" * SLOW_STREAM_BYTES
  slow_result = {}
  slow_thread = Thread.new do
    sock = TCPSocket.new("127.0.0.1", report_port)
    sock.setsockopt(Socket::IPPROTO_TCP, Socket::TCP_NODELAY, 1)
    begin
      ref = DRb::DRbObject.new_with_uri(report_uri)
      frames = [
        msg.dump(ref.__drbref),
        msg.dump("slow_echo"),
        msg.dump(1),
        msg.dump(slow_payload),
        msg.dump(nil),
      ]
      sock.write(frames[0])
      sock.write(frames[1])
      sock.write(frames[2])
      big_frame = frames[3]
      header = big_frame.byteslice(0, 4)
      body = big_frame.byteslice(4..)
      sock.write(header)
      chunk_size = 16 * 1024
      first = true
      body.bytes.each_slice(chunk_size) do |chunk_bytes|
        chunk = chunk_bytes.pack("C*")
        sock.write(chunk)
        if first
          first = false
          sleep 0.25 # let the server block inside read(sz) for the body
          slow_result[:header_phase] = true
          sleep 0.05
          slow_result[:resume] = true # driver performs adjustment while body is mid-flight
          # Wait for the driver to finish the scoped adjustment.
          sleep 0.35
        else
          sleep 0.012
        end
      end
      sock.write(frames[4]) # block packet, only after the big body
      succ, reply = msg.recv_reply(sock)
      slow_result[:succ] = succ
      slow_result[:reply] = reply
    rescue Exception => e # rubocop:disable Lint/RescueException
      slow_result[:error] = "#{e.class}: #{e.message}"
    ensure
      sock.close rescue nil
    end
  end

  # Give the slow sender time to write its header and first body chunk.
  deadline = now_monotonic + 5
  sleep 0.05 until slow_result[:header_phase] || now_monotonic > deadline

  # ---- The incident lever: process-global tiny default, then the scoped fix -
  send_cmd("cmd" => "global", "limit" => GLOBAL_TINY_LIMIT)
  global_event = wait_event("global-applied")
  check("global_default_does_not_move_live_instances",
        global_event["class_default"] == GLOBAL_TINY_LIMIT &&
        global_event["report_limit"] == 16 * 1024 * 1024 &&
        global_event["ops_limit"] == 4 * 1024 * 1024,
        global_event)

  # A real small call to the independent port while the global is tiny must
  # still succeed and be served by ops on its own port.
  global_ops_row, global_ops_ok, global_ops_res, _ =
    record_call(-1, "ops", ops_port, "global-probe", ops_uri, :echo_bytes, "g" * 64)
  check("other_port_survives_global_default_change",
        global_ops_ok && global_ops_res.is_a?(Hash) &&
        global_ops_res["service"] == "ops" && global_ops_res["port"] == ops_port,
        global_ops_row)

  send_cmd("cmd" => "adjust", "target" => "report", "limit" => TARGET_TIGHT_LIMIT)
  adjust_event = wait_event("target-adjusted") do |e|
    e["target"] == "report"
  end
  check("target_limit_scoped_to_report_instance",
        adjust_event["limit"] == TARGET_TIGHT_LIMIT &&
        adjust_event["report_limit"] == TARGET_TIGHT_LIMIT &&
        adjust_event["ops_limit"] == OPS_INITIAL_LIMIT &&
        adjust_event["pid"] == srv_pid,
        adjust_event)

  # Let the segmented stream finish and collect the big in-flight report.
  slow_thread.join(30)
  big_ok, big_result, _big_ms, big_error = big_thread.value

  expected_big_checksum = big_payload.each_byte.inject(0) { |acc, b| (acc + b) & 0xffffffff }
  check("pre_admission_big_report_completes_full",
        big_ok && big_result.is_a?(Hash) && big_result["bytes"] == BIG_REPORT_BYTES &&
        big_result["checksum"] == expected_big_checksum &&
        big_result["service"] == "report" && big_result["pid"] == srv_pid,
        { ok: big_ok, error: big_error&.message, bytes: big_result&.dig("bytes"),
          checksum: big_result&.dig("checksum"), expected_checksum: expected_big_checksum })

  slow_checksum = slow_payload.each_byte.inject(0) { |acc, b| (acc + b) & 0xffffffff }
  check("old_segmented_stream_completes_across_tightening",
        slow_result[:succ] == true && slow_result[:reply].is_a?(Hash) &&
        slow_result[:reply]["bytes"] == SLOW_STREAM_BYTES &&
        slow_result[:reply]["checksum"] == slow_checksum,
        { error: slow_result[:error], succ: slow_result[:succ],
          reply: slow_result[:reply].is_a?(Hash) ? slow_result[:reply].slice("bytes", "checksum") : slow_result[:reply] })

  send_cmd("cmd" => "gc")
  wait_event("gc-done")
  rss_heavy = rss_kb(srv_pid)

  # ---- Phase 3: 16 concurrent clients, per-call service identity -----------
  gate = Queue.new
  worker_threads = CONCURRENCY.times.map do |peer|
    Thread.new do
      gate.pop # start barrier
      rows = []
      2.times do |k|
        row, ok, _res, _err = record_call(peer, "ops", ops_port, "concurrent-small-#{k}",
                                          ops_uri, :echo_bytes, "o" * SMALL_BYTES)
        rows << row
      end
      2.times do |k|
        row, ok, _res, _err = record_call(peer, "report", report_port, "concurrent-small-tight-#{k}",
                                          report_uri, :echo_bytes, "r" * SMALL_BYTES)
        rows << row
      end
      2.times do |k|
        row, _ok, _res, err = record_call(peer, "report", report_port, "concurrent-overlimit-#{k}",
                                          report_uri, :echo_bytes, "z" * OVERSIZE_BYTES)
        rows << row
        row["expected_error"] = true
      end
      rows
    end
  end
  phase_started = now_monotonic
  CONCURRENCY.times { gate << :go }
  worker_results = worker_threads.map { |t| t.value }
  phase_ms = (now_monotonic - phase_started) * 1000

  concurrent_records = worker_results.flatten

  ops_small = concurrent_records.select { |r| r["route"] == "ops" }
  report_small = concurrent_records.select { |r| r["route"] == "report" && r["kind"].start_with?("concurrent-small") }
  overlimit = concurrent_records.select { |r| r["kind"].start_with?("concurrent-overlimit") }

  check("six_calls_per_peer_16_peers", concurrent_records.size == CONCURRENCY * 6,
        { records: concurrent_records.size, phase_ms: phase_ms.round(1) })
  check("all_other_route_small_calls_have_results",
        ops_small.size == 32 && ops_small.all? { |r| r["ok"] && r["identity"]&.dig("service") == "ops" &&
          r["identity"]&.dig("port") == ops_port && r["identity"]&.dig("pid") == srv_pid },
        { count: ops_small.size, failed: ops_small.reject { |r| r["ok"] }.map { |r| r["error_message"] }.first(5) })
  check("target_small_calls_still_succeed_under_scoped_limit",
        report_small.size == 32 && report_small.all? { |r| r["ok"] && r["identity"]&.dig("service") == "report" &&
          r["identity"]&.dig("port") == report_port && r["identity"]&.dig("pid") == srv_pid },
        { count: report_small.size, failed: report_small.reject { |r| r["ok"] }.map { |r| [r["error_class"], r["error_message"]] }.first(5) })
  check("overlimit_items_fail_explicitly",
        overlimit.size == 32 && overlimit.all? { |r| !r["ok"] && r["error_class"] == "DRb::DRbConnError" &&
          r["error_message"].to_s.include?("too large packet") },
        { count: overlimit.size, samples: overlimit.first(3).map { |r| [r["error_class"], r["error_message"]] } })
  check("identity_log_covers_every_concurrent_call",
        concurrent_records.all? { |r| r["peer"].between?(0, 15) && r["port"] == (r["route"] == "ops" ? ops_port : report_port) &&
          (r["ok"] ? r["identity"].is_a?(Hash) && r["identity"]["pid"] == srv_pid : !r["error_message"].to_s.empty?) },
        { peers: concurrent_records.map { |r| r["peer"] }.uniq.sort })

  # ---- Final liveness, PID and RSS budget --------------------------------
  send_cmd("cmd" => "gc")
  wait_event("gc-done")
  rss_final = rss_kb(srv_pid)
  final_ops, ok_final_ops, final_ops_res, _ = record_call(-1, "ops", ops_port, "final", ops_uri, :echo_bytes, "f" * 32)
  final_report, ok_final_report, final_report_res, _ = record_call(-1, "report", report_port, "final", report_uri, :echo_bytes, "f" * 32)
  pid_alive = begin
    Process.kill(0, srv_pid) == 1
  rescue Errno::ESRCH
    false
  end
  check("both_services_alive_same_pid_after_workload",
        ok_final_ops && ok_final_report && final_ops_res["pid"] == srv_pid && final_report_res["pid"] == srv_pid &&
        pid_alive,
        { ops: final_ops.fetch("identity", nil), report: final_report.fetch("identity", nil), pid_alive: pid_alive })

  rss0_kb = rss0["VmRSS"].to_i
  rss_final_kb = rss_final["VmRSS"].to_i
  rss_delta_bytes = (rss_final_kb - rss0_kb) * 1024
  check("rss_growth_within_20mib", rss_delta_bytes <= RSS_BUDGET_BYTES,
        { rss_ready_kb: rss0_kb, rss_warm_kb: rss_warm["VmRSS"]&.to_i,
          rss_heavy_kb: rss_heavy["VmRSS"]&.to_i, rss_final_kb: rss_final_kb,
          rss_hwm_final_kb: rss_final["VmHWM"]&.to_i, delta_bytes: rss_delta_bytes,
          budget_bytes: RSS_BUDGET_BYTES })

  # Every event came from the same server PID.
  event_pids = event_trace.map { |e| e["pid"] }.compact.uniq
  check("pid_unchanged_for_entire_session", event_pids == [srv_pid] && srv_pid == server_pid,
        { event_pids: event_pids, spawn_pid: server_pid })

  # ---- Shutdown the server gracefully --------------------------------------
  send_cmd("cmd" => "shutdown")
  shutting = wait_event("shutting-down", timeout: 10)
  wait_thr.join(15)
  exit_status = wait_thr.value
  check("server_process_exited_cleanly", exit_status&.success? == true,
        { exitstatus: exit_status&.exitstatus, shutting_pid: shutting["pid"] })
rescue Exception => e # rubocop:disable Lint/RescueException
  fatal = { class: e.class.name, message: e.message, backtrace: e.backtrace.first(12) }
  puts "DRIVER_FATAL #{JSON.generate(fatal)}"
  begin
    send_cmd("cmd" => "shutdown")
  rescue StandardError
    nil
  end
  sleep 0.5
  Process.kill("TERM", server_pid) rescue nil
ensure
  begin
    stdin.close
  rescue StandardError
    nil
  end
  reader.join(3)
end

passed = checks.count { |c| c[:passed] }
failed = checks.reject { |c| c[:passed] }

records.each_with_index { |row, index| row["seq"] = index }
File.open(RECORDS_PATH, "w") do |f|
  records.each { |row| f.puts(JSON.generate(row)) }
end

summary = {
  question: "R096-drb-load-limit-scoping",
  lib_dir: LIB_DIR,
  ruby: RUBY_VERSION,
  drb_version: DRb::VERSION,
  concurrency: CONCURRENCY,
  total_checks: checks.size,
  passed_checks: passed,
  failed_checks: failed.map { |c| { name: c[:name], detail: c[:detail] } },
  call_records: records.size,
  counts: {
    ops_success: records.count { |r| r["route"] == "ops" && r["ok"] },
    report_small_success: records.count { |r| r["route"] == "report" && r["ok"] },
    report_overlimit_failure: records.count { |r| r["route"] == "report" && !r["ok"] },
  },
  rss: { ready_kb: rss0&.[]("VmRSS"), final_kb: rss_final&.[]("VmRSS"), hwm_kb: rss_final&.[]("VmHWM") },
  fatal: fatal,
  checks: checks,
}
File.write(RESULT_PATH, JSON.pretty_generate(summary))
puts "ACCEPTANCE_SUMMARY #{JSON.generate({ total: checks.size, passed: passed, failed: failed.size,
                                         records: records.size, result: RESULT_PATH, log: RECORDS_PATH })}"
exit(fatal || !failed.empty? ? 1 : 0)
