# frozen_string_literal: true
require "json"
require "open3"
require "fileutils"
require "securerandom"

WORK = "/work"
$LOAD_PATH.unshift("#{WORK}/lib")
require "faktory"

host = ENV.fetch("LAB_OLD_HOST")
port = ENV["LAB_OLD_PORT"] || "7419"
url = "tcp://#{host}:#{port}"
run = "diag-#{Time.now.strftime('%H%M%S')}-#{SecureRandom.hex(2)}"
state = "#{WORK}/scenario/state/#{run}"
FileUtils.mkdir_p("#{state}/identities")
puts "DIAG host=#{host} url=#{url} run=#{run}"

client = Faktory::Client.new(url: url, timeout: 10)
client.flush
3.times do |i|
  biz = "diag-#{i}"
  payload = { "jid" => biz, "queue" => "diagqa", "jobtype" => "T022Job",
              "args" => [biz, 0.05, "load", "diagqa"], "retry" => 0 }
  ret = client.push(payload)
  puts "PUSH #{biz} => #{ret.inspect}"
end
info = client.info
puts "QUEUES_AFTER_PUSH=#{JSON.generate(info["faktory"]["queues"])}"
puts "COUNTERS=#{JSON.generate(info["faktory"].slice("total_enqueued","total_processed","total_failures"))}"

env = ENV.to_h.merge(
  "FAKTORY_URL" => url,
  "T022_RUN_ID" => run,
  "T022_STATE" => "#{WORK}/scenario/state",
  "T022_WORKER_NAME" => "diag",
  "T022_SIDE" => "old",
  "FAKTORY_HEARTBEAT_INTERVAL" => "1",
  "RUBYLIB" => "#{WORK}/lib:#{ENV["RUBYLIB"]}"
)
log_path = "#{state}/worker.log"
log_io = File.open(log_path, "wb")
cmd = ["ruby", "-I#{WORK}/lib", "#{WORK}/bin/faktory-worker",
       "-r", "#{WORK}/scenario/t022_worker.rb", "-c", "2", "-t", "8",
       "-l", "diag-label", "-q", "diagqa"]
stdin, stdout, stderr, wait_thr = Open3.popen3(env, *cmd, chdir: WORK)
reader = Thread.new do
  [stdout, stderr].each do |io|
    io.each_line { |line| log_io.write(line); log_io.flush }
  end
end
pid = wait_thr.pid
puts "WORKER_PID=#{pid}"

sleep 12
puts "LEDGER_EXISTS=#{File.exist?("#{state}/ledger.jsonl")}"
if File.exist?("#{state}/ledger.jsonl")
  puts "LEDGER:"
  puts File.read("#{state}/ledger.jsonl")
end
info2 = client.info
puts "QUEUES_AFTER_12S=#{JSON.generate(info2["faktory"]["queues"])}"
puts "COUNTERS_AFTER=#{JSON.generate(info2["faktory"].slice("total_enqueued","total_processed","total_failures"))}"
begin
  require "net/http"
  html = Net::HTTP.get(URI("http://#{host}:7420/busy"))
  puts "BUSY_HAS_DIAG_WID_LABEL=#{html.include?("diag-label")}"
  m = html[/<table class="workers".*?<\/table>/m]
  puts "WORKING_TABLE=#{m ? m.gsub(/<[^>]+>/, ' ').gsub(/\s+/, ' ')[0, 800] : 'none'}"
rescue => e
  puts "HTTP_ERR #{e.class}: #{e.message}"
end

Process.kill("TERM", pid)
begin
  wait_thr.value
rescue => e
  puts "wait err #{e.class}"
end
sleep 2
log_io.close
puts "===== WORKER LOG ====="
puts File.read(log_path)[-4000..]
puts "DIAG_DONE"
