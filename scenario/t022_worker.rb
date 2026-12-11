# frozen_string_literal: true

# T022 dual-broker handover worker app.
#
# Loaded with:
#   ruby -I/work/lib /work/bin/faktory-worker -r /work/scenario/t022_worker.rb ...
#
# It records every job transition to a shared JSONL ledger under
# T022_STATE/T022_RUN_ID and provides a file-based exactly-once fence for the
# dual-write stream (the same logical business key is pushed to both brokers).

require "faktory"
require "json"
require "fileutils"
require "securerandom"

module T022Lab
  module_function

  def run_id
    ENV.fetch("T022_RUN_ID", "run")
  end

  def state_dir
    ENV.fetch("T022_STATE", "/work/scenario/state")
  end

  def dir
    @dir ||= File.join(state_dir, run_id)
  end

  def ledger_path
    File.join(dir, "ledger.jsonl")
  end

  def fence_dir
    File.join(dir, "fences")
  end

  def identity_dir
    File.join(dir, "identities")
  end

  def log_path
    File.join(dir, "worker-#{ENV.fetch('T022_WORKER_NAME', 'unnamed')}.jsonl")
  end

  def setup!
    FileUtils.mkdir_p([dir, fence_dir, identity_dir])
  end

  def now_mono
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  # Works against both the patched gem (Faktory::Client.wid) and the base
  # commit (class variable only) so the same harness runs MODE=fixed|broken.
  def current_wid
    return Faktory::Client.wid if Faktory::Client.respond_to?(:wid)
    Faktory::Client.class_variable_get(:@@random_process_wid)
  rescue StandardError
    nil
  end

  # Append one ledger event.  A single worker process has multiple processor
  # threads, so guard the append with a file lock.
  def record(event, **fields)
    setup!
    entry = {
      ts: Time.now.utc.iso8601(3),
      mono: now_mono.round(4),
      event: event,
      pid: Process.pid,
      worker: ENV["T022_WORKER_NAME"],
      side: ENV["T022_SIDE"],
      wid: current_wid,
      queues: Faktory.options[:queues],
      concurrency: Faktory.options[:concurrency]
    }.merge(fields)

    File.open(ledger_path, "a") do |io|
      io.flock(File::LOCK_EX)
      io.puts(JSON.generate(entry))
      io.flock(File::LOCK_UN)
    end
    entry
  rescue StandardError => ex
    warn "T022 ledger write failed: #{ex.class}: #{ex.message}"
  end

  # Atomic cross-process/cross-thread fence for one logical business key.
  # Returns true only for the first execution across the whole lab fleet.
  def acquire_fence(biz)
    setup!
    safe = biz.to_s.gsub(/[^A-Za-z0-9_.-]/, "_")
    path = File.join(fence_dir, safe)
    begin
      File.open(path, File::CREAT | File::EXCL | File::WRONLY) do |io|
        io.write("#{Process.pid} #{Thread.current.object_id}\n")
      end
      true
    rescue Errno::EEXIST
      false
    end
  end

  def write_identity!
    setup!
    payload = {
      worker: ENV["T022_WORKER_NAME"],
      side: ENV["T022_SIDE"],
      pid: Process.pid,
      wid: current_wid,
      identity: Faktory.options[:identity],
      queues: Faktory.options[:queues],
      labels: Faktory.options[:labels],
      concurrency: Faktory.options[:concurrency],
      url: ENV["FAKTORY_URL"],
      heartbeat_interval: ENV["FAKTORY_HEARTBEAT_INTERVAL"]
    }
    File.write(File.join(identity_dir, "#{ENV.fetch('T022_WORKER_NAME', 'unnamed')}.json"),
               JSON.generate(payload))
  end
end

T022Lab.setup!
T022Lab.write_identity!
T022Lab.record("boot")

class T022Job
  include Faktory::Job

  # args: [biz, duration_seconds, mode, queue_tag]
  #   mode "load" -> unique throughput job, no fence
  #   mode "dual" -> dual-written logical key, fenced exactly once
  #   mode "slow-switch" -> tagged slow job used to prove in-flight drain
  def perform(biz, duration = 0.02, mode = "load", queue_tag = "default")
    jid = respond_to?(:jid) ? jid : nil
    T022Lab.record("start", biz: biz, jid: jid, mode: mode, queue_tag: queue_tag,
                   duration: duration.to_f)

    effect = true
    if mode == "dual"
      effect = T022Lab.acquire_fence(biz)
      unless effect
        T022Lab.record("duplicate_skip", biz: biz, jid: jid, queue_tag: queue_tag)
        return
      end
    end

    sleep(duration.to_f) if duration.to_f > 0

    T022Lab.record("finish", biz: biz, jid: jid, mode: mode, queue_tag: queue_tag,
                    effect: effect, duration: duration.to_f)
  rescue StandardError => ex
    T022Lab.record("job_error", biz: biz, jid: respond_to?(:jid) ? jid : nil,
                    error: "#{ex.class}: #{ex.message}")
    raise
  end
end
