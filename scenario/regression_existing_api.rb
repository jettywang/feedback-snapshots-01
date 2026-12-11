# Regression check for the pre-existing Faktory client/mutate APIs after the
# cancellation-layer change. Runs against the lab OLD broker (fresh per request).
require "json"
require "securerandom"

old_host = ENV.fetch("LAB_OLD_HOST", "127.0.0.1")
port = ENV["LAB_OLD_PORT"] || "7419"
ENV["FAKTORY_URL"] = "tcp://#{old_host}:#{port}"
$LOAD_PATH.unshift(File.expand_path("../lib", __dir__))
require "faktory"
require "faktory/mutate"

failures = []
def check(name, condition, detail = nil)
  puts "#{condition ? "PASS" : "FAIL"} #{name}#{detail ? " :: #{detail.inspect[0, 300]}" : ""}"
  raise "REGRESSION_FAILED: #{name}" unless condition
end

class RegressionJob
  include Faktory::Job
  def perform(arg)
    $performed << arg
  end
end
$performed = []

cl = Faktory::Client.new(url: ENV["FAKTORY_URL"])
cl.flush
check("client.info works", cl.info.dig("faktory", "tasks", "Scheduled", "size") == 0)

# --- Legacy scheduled discard with type + regexp filter (mirrors test/mutate_test) ---
RegressionJob.perform_in(12 * 60, "elephant")
RegressionJob.perform_in(13 * 60, "zebra")
check("two scheduled jobs", cl.info["faktory"]["tasks"]["Scheduled"]["size"] == 2)

cl.discard(Faktory::SCHEDULED) do |jobs|
  jobs.with_type(RegressionJob)
  jobs.matching("*elephant*")
end
check("filtered discard removes only elephant", cl.info["faktory"]["tasks"]["Scheduled"]["size"] == 1)

cl.discard(Faktory::SCHEDULED)
check("clear all scheduled", cl.info["faktory"]["tasks"]["Scheduled"]["size"] == 0)

# --- Legacy exact-jid discard on retries still works and is precise ---
jid = "regression-retry-" + SecureRandom.hex(8)
cl.push("jid" => jid, "jobtype" => "RegressionJob", "queue" => "regq",
        "args" => [{ "summary_no" => "BIZ-REG" }], "retry" => 5)
job = cl.fetch("regq")
check("fetch returns pushed jid", job && job["jid"] == jid, job&.dig("jid"))
cl.fail(jid, RuntimeError.new("regression failure"))
sleep 0.4
check("job moved to retries", cl.info["faktory"]["tasks"]["Retries"]["size"] == 1)

cl.discard(Faktory::RETRIES) { |filter| filter.jids = [jid] }
sleep 0.2
check("legacy jids filter discards retry", cl.info["faktory"]["tasks"]["Retries"]["size"] == 0)

# --- kill via legacy API moves to dead ---
jid_kill = "regression-kill-" + SecureRandom.hex(8)
cl.push("jid" => jid_kill, "jobtype" => "RegressionJob", "queue" => "regq", "args" => [1], "retry" => 5)
jk = cl.fetch("regq")
cl.fail(jk["jid"], RuntimeError.new("kill me"))
sleep 0.4
cl.kill(Faktory::RETRIES) { |filter| filter.jids = [jid_kill] }
sleep 0.2
info = cl.info["faktory"]["tasks"]
check("legacy kill moves retry to dead", info["Retries"]["size"] == 0 && info["Dead"]["size"] == 1, info)

# --- queue latency and push return contract unchanged ---
latency = cl.queue_latency("regq")
check("queue_latency returns hash", latency.is_a?(Hash) && latency.key?("regq"), latency)
jid_push = cl.push("jobtype" => "RegressionJob", "queue" => "regq", "args" => ["ok"])
check("push returns jid string", jid_push.is_a?(String) && jid_push.length == 24, jid_push)
fetched = cl.fetch("regq")
check("fetched auto-jid job", fetched && fetched["jobtype"] == "RegressionJob")
cl.ack(fetched["jid"])

# --- New API is available on the same client and reports not_found cleanly ---
result = cl.cancel_job("definitely-missing-jid-#{SecureRandom.hex(6)}")
check("new cancel_job not_found", result.status == :not_found, result.to_h)
state = cl.job_state(jid)
check("job_state returns JobState", state.is_a?(Faktory::JobState), state.to_h)

cl.close
puts "REGRESSION_OK"
