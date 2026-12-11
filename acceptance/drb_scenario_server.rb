# frozen_string_literal: true
#
# Two DRb services in ONE Ruby process on two independent ports:
#   * "report"  - the target large-report entry (adjustable body limit)
#   * "ops"     - the independent operations route (must stay isolated)
#
# The server speaks JSON-lines control commands on STDIN and emits JSON-lines
# events on STDOUT.  All diagnostics go to STDERR so STDOUT stays the event
# channel.  It is driven by drb_load_limit_acceptance.rb.

lib_dir = ENV.fetch("DRB_LIB_DIR", File.expand_path("../lib", __dir__))
require File.join(lib_dir, "drb", "drb")
require "json"
require "socket"

REPORT_INITIAL_LIMIT = Integer(ENV["REPORT_INITIAL_LIMIT"] || (16 * 1024 * 1024))
OPS_LIMIT = Integer(ENV["OPS_LIMIT"] || (4 * 1024 * 1024))

$event_mutex = Mutex.new
def emit(event)
  line = JSON.generate(event)
  $event_mutex.synchronize { $stdout.puts(line); $stdout.flush }
  $stderr.puts "[server] #{line}"
end

def rss_snapshot
  status = File.read("/proc/self/status")
  values = {}
  status.each_line do |line|
    if line.start_with?("VmRSS:", "VmHWM:", "VmPeak:")
      key, value = line.split(":", 2)
      values[key.strip] = value.strip
    end
  end
  values
rescue Errno::ENOENT
  {}
end

class ReportFront
  def initialize(port)
    @port = port
  end

  def echo_bytes(payload)
    { "service" => "report", "port" => @port, "pid" => Process.pid,
      "bytes" => payload.bytesize }
  end

  def who(tag, payload_bytes)
    { "service" => "report", "port" => @port, "pid" => Process.pid,
      "tag" => tag, "echo_bytes" => payload_bytes }
  end

  # Large report call that is already admitted (request fully received and
  # dispatched) just before the limit adjustment.  It stays in flight long
  # enough for the driver to change the target rule, then returns the full
  # checksum of the payload.
  def report_big(payload)
    emit(event: "report-started", pid: Process.pid, port: @port, bytes: payload.bytesize)
    sleep Float(ENV.fetch("BIG_HOLD_SECONDS", "1.2"))
    checksum = payload.each_byte.inject(0) { |acc, byte| (acc + byte) & 0xffffffff }
    { "service" => "report", "port" => @port, "pid" => Process.pid,
      "bytes" => payload.bytesize, "checksum" => checksum }
  end

  # Segmented echo used by the raw slow-send client: the length header is
  # admitted under the old limit while the body is still arriving when the
  # rule is tightened.
  def slow_echo(payload)
    { "service" => "report", "port" => @port, "pid" => Process.pid,
      "bytes" => payload.bytesize,
      "checksum" => payload.each_byte.inject(0) { |acc, byte| (acc + byte) & 0xffffffff } }
  end
end

class OpsFront
  def initialize(port)
    @port = port
  end

  def echo_bytes(payload)
    { "service" => "ops", "port" => @port, "pid" => Process.pid,
      "bytes" => payload.bytesize }
  end

  def who(tag, payload_bytes)
    { "service" => "ops", "port" => @port, "pid" => Process.pid,
      "tag" => tag, "echo_bytes" => payload_bytes }
  end
end

def free_tcp_port
  sock = TCPServer.new("127.0.0.1", 0)
  port = sock.addr[1]
  sock.close
  port
end

report_port = Integer(ENV["REPORT_PORT"] || free_tcp_port)
ops_port = Integer(ENV["OPS_PORT"] || free_tcp_port)

report_server = DRb::DRbServer.new(
  "druby://127.0.0.1:#{report_port}", ReportFront.new(report_port),
  { load_limit: REPORT_INITIAL_LIMIT, verbose: false }
)
ops_server = DRb::DRbServer.new(
  "druby://127.0.0.1:#{ops_port}", OpsFront.new(ops_port),
  { load_limit: OPS_LIMIT, verbose: false }
)

servers = { "report" => report_server, "ops" => ops_server }

emit(event: "ready", pid: Process.pid,
     report_port: report_port, ops_port: ops_port,
     report_uri: report_server.uri, ops_uri: ops_server.uri,
     report_limit: report_server.config[:load_limit],
     ops_limit: ops_server.config[:load_limit],
     class_default: DRb::DRbServer.class_variable_get(:@@load_limit),
     accessor_available: report_server.respond_to?(:load_limit=),
     rss: rss_snapshot, ruby: RUBY_VERSION, drb_version: DRb::VERSION)

# Control loop on the main thread; DRb servers run their own accept/worker
# threads, so adjusting a limit here never restarts anything and keeps PID.
$stdin.each_line do |line|
  line = line.strip
  next if line.empty?
  begin
    cmd = JSON.parse(line)
  rescue JSON::ParserError => e
    emit(event: "command-error", error: e.message)
    next
  end
  case cmd["cmd"]
  when "global"
    # The wrong lever from the incident: a process-wide default.  It must
    # only seed future servers and must not touch the two live instances.
    DRb::DRbServer.default_load_limit(Integer(cmd["limit"]))
    emit(event: "global-applied", pid: Process.pid,
         class_default: DRb::DRbServer.class_variable_get(:@@load_limit),
         report_limit: report_server.config[:load_limit],
         ops_limit: ops_server.config[:load_limit])
  when "adjust"
    name = cmd["target"]
    server = servers[name]
    raise "unknown target #{name.inspect}" unless server
    value = Integer(cmd["limit"])
    # The live per-instance configuration is the scoped rule.  On the fixed
    # library the protocol/message layer resolves this same hash per packet;
    # the instance accessor (when provided) writes the same entry.
    server.config[:load_limit] = value
    accessor_available = server.respond_to?(:load_limit=)
    server.load_limit=(value) if accessor_available
    emit(event: "target-adjusted", pid: Process.pid, target: name,
         limit: server.config[:load_limit], accessor_available: accessor_available,
         report_limit: report_server.config[:load_limit],
         ops_limit: ops_server.config[:load_limit])
  when "gc"
    GC.start
    emit(event: "gc-done", pid: Process.pid, rss: rss_snapshot)
  when "rss"
    emit(event: "rss", pid: Process.pid, rss: rss_snapshot,
         report_limit: report_server.config[:load_limit],
         ops_limit: ops_server.config[:load_limit])
  when "shutdown"
    emit(event: "shutting-down", pid: Process.pid)
    report_server.stop_service
    ops_server.stop_service
    break
  else
    emit(event: "command-error", error: "unknown cmd #{cmd['cmd'].inspect}")
  end
end

emit(event: "exited", pid: Process.pid)
