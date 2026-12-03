# frozen_string_literal: true

module MetricsDrill
  # Fixed, repeatable incident timeline (all times UTC).
  #
  #   03:04:05  W0 adjacent normal success OldWindowOk (12ms -> "20ms" bucket)
  #   03:04:50  CrossBoundary job starts inside W0
  #   03:04:59  the OLD window (W0=03:04) refresh fires concurrently and hits
  #             the scripted receipt failure (inside the long job's block, the
  #             way a beat thread's flush interleaves with job execution)
  #   03:05:12  CrossBoundary ends in W1=03:05 after 280ms ("335ms" bucket)
  #   03:05:20  W1 adjacent normal failure NewWindowFail (no timing recorded)
  #   03:05:30  healthy W1 refresh -> both cross-boundary success and failure
  #   03:05:45  incident query read-back
  #   03:06:05  recovery action (only mode A re-drives the lost W0 sample)
  #   03:06:30  recovery query read-back
  module Timeline
    DATE = "2026-12-04"
    W0_BUCKET = "2026-12-04T03:04:00Z"
    W1_BUCKET = "2026-12-04T03:05:00Z"
    W0_MINUTE_KEY = "j|261204|3:04"
    W1_MINUTE_KEY = "j|261204|3:05"
    MID_KEY = "j|261204|3:0"
    W0_HIST_KEY = "h|Drill::OldWindowOk-4-3:4"
    W1_HIST_KEY = "h|Drill::CrossBoundary-4-3:5"

    KLASS_W0_OK = "Drill::OldWindowOk"
    KLASS_CROSS = "Drill::CrossBoundary"
    KLASS_W1_FAIL = "Drill::NewWindowFail"

    T_W0_OK = Time.utc(2026, 12, 4, 3, 4, 5)
    T_START = Time.utc(2026, 12, 4, 3, 4, 50)
    T_W0_FLUSH = Time.utc(2026, 12, 4, 3, 4, 59)
    T_END = Time.utc(2026, 12, 4, 3, 5, 12)
    T_W1_FAIL = Time.utc(2026, 12, 4, 3, 5, 20)
    T_W1_FLUSH = Time.utc(2026, 12, 4, 3, 5, 30)
    T_INCIDENT_QUERY = Time.utc(2026, 12, 4, 3, 5, 45)
    T_REDRIVE = Time.utc(2026, 12, 4, 3, 6, 5)
    T_RECOVERY_QUERY = Time.utc(2026, 12, 4, 3, 6, 30)

    DURATION_W0_OK_MS = 12
    DURATION_CROSS_MS = 280
  end

  class Runner
    include Timeline

    def initialize(output_root: nil, verbose: false)
      @output_root = output_root
      @verbose = verbose
    end

    def run
      report = {
        "drill" => "sidekiq-metrics-window-fault-drill",
        "generated_at" => Time.now.utc.iso8601,
        "repo_root" => MetricsDrill::REPO_ROOT,
        "real_code" => [
          "lib/sidekiq/metrics/tracking.rb (ExecutionTracker + Middleware)",
          "lib/sidekiq/metrics/shared.rb (Counter + Histogram)",
          "lib/sidekiq/metrics/query.rb (Query)"
        ],
        "timeline" => timeline_docs,
        "scenarios" => {
          "not_accepted" => run_scenario(:not_accepted),
          "ack_lost" => run_scenario(:ack_lost)
        }
      }
      report["checks"] = collect_checks(report)
      report["report_markdown"] = MarkdownReport.build(report)

      write_artifacts(report) if @output_root
      print_summary(report) if @verbose
      report
    end

    private

    def timeline_docs
      [
        { "at" => T_W0_OK.utc.iso8601, "window" => "W0 03:04", "event" => "normal success #{KLASS_W0_OK} #{DURATION_W0_OK_MS}ms" },
        { "at" => T_START.utc.iso8601, "window" => "W0 03:04", "event" => "cross-boundary job #{KLASS_CROSS} starts" },
        { "at" => T_W0_FLUSH.utc.iso8601, "window" => "W0 03:04", "event" => "old-window refresh flush(03:04:59) hits scripted fault" },
        { "at" => T_END.utc.iso8601, "window" => "W1 03:05", "event" => "cross-boundary job ends after #{DURATION_CROSS_MS}ms" },
        { "at" => T_W1_FAIL.utc.iso8601, "window" => "W1 03:05", "event" => "normal failure #{KLASS_W1_FAIL} raises" },
        { "at" => T_W1_FLUSH.utc.iso8601, "window" => "W1 03:05", "event" => "healthy W1 refresh writes minute + histogram buckets" },
        { "at" => T_INCIDENT_QUERY.utc.iso8601, "window" => "-", "event" => "incident Query read-back" },
        { "at" => T_REDRIVE.utc.iso8601, "window" => "W0 03:04", "event" => "recovery: re-drive lost W0 sample through real middleware/flush (mode A only)" },
        { "at" => T_RECOVERY_QUERY.utc.iso8601, "window" => "-", "event" => "recovery Query read-back" }
      ]
    end

    def run_scenario(mode)
      clock = ControlledClock.new(time: T_W0_OK)
      redis = RecordingRedis.new(time_provider: -> { clock.iso8601 })
      pool = redis.pool
      config = DrillConfig.new(pool)

      tracker = Sidekiq::Metrics::ExecutionTracker.new(config)
      # Bind the real tracker's monotonic clock seam to the controlled clock.
      tracker.define_singleton_method(:mono_ms) { clock.mono_ms }
      middleware = Sidekiq::Metrics::Middleware.new(tracker)

      ledger = []
      refreshes = []

      # --- W0 adjacent normal success ---------------------------------------
      clock.set_now!(T_W0_OK)
      ledger << execute_job(middleware, clock, KLASS_W0_OK, DURATION_W0_OK_MS,
                            window: "W0 03:04", written_by: "old-window refresh (faulted)")

      # --- Crossing job: starts in W0; the concurrent W0 refresh fires while
      # the job is in flight (its counters are only recorded after yield). ---
      clock.set_now!(T_START)
      crossing = execute_job(middleware, clock, KLASS_CROSS, DURATION_CROSS_MS,
                             window: "W1 03:05 (attributed at flush)",
                             written_by: "healthy W1 refresh") do
        clock.set_now!(T_W0_FLUSH)
        refreshes << old_window_refresh(tracker, clock, redis, mode)
        clock.set_now!(T_END)
      end
      ledger << crossing

      # Store state immediately after the old-window refresh (before the W1
      # refresh and before any recovery redrive): this is the evidence for
      # "nothing accepted" vs "applied before ack loss".
      store_after_w0_refresh = redis.snapshot_store

      # --- W1 adjacent normal failure ---------------------------------------
      clock.set_now!(T_W1_FAIL)
      ledger << execute_job(middleware, clock, KLASS_W1_FAIL, 0, fails: true,
                            window: "W1 03:05", written_by: "healthy W1 refresh")

      # --- Healthy W1 refresh ------------------------------------------------
      clock.set_now!(T_W1_FLUSH)
      redis.phase = "write-w1"
      refreshes << healthy_refresh(tracker, clock, redis, "new-window-W1")

      # --- Incident read-back ------------------------------------------------
      redis.phase = "query-incident"
      incident_query = read_back(pool, T_INCIDENT_QUERY)

      # --- Recovery ----------------------------------------------------------
      recovery_steps = recover(mode:, tracker:, middleware:, clock:, redis:)

      # --- Recovery read-back ------------------------------------------------
      redis.phase = "query-recovery"
      recovery_query = read_back(pool, T_RECOVERY_QUERY)

      {
        "mode" => mode.to_s,
        "fault_description" => fault_description(mode),
        "ledger" => ledger,
        "refreshes" => refreshes,
        "recovery_steps" => recovery_steps,
        "incident_query" => incident_query,
        "recovery_query" => recovery_query,
        "window_table" => {
          "incident" => window_rows(incident_query),
          "recovery" => window_rows(recovery_query)
        },
        "store" => redis.snapshot_store,
        "store_after_w0_refresh" => store_after_w0_refresh,
        "command_log" => redis.command_log,
        "fault_events" => redis.fault_events
      }
    end

    def fault_description(mode)
      case mode
      when :not_accepted
        "Storage rejects the old-window refresh before applying commands; the client gets no acceptance. flush already reset in-memory counters."
      when :ack_lost
        "Storage applies every old-window command, but the final reply/ack is lost; the client sees failure while data is durable."
      end
    end

    def execute_job(middleware, clock, klass, duration_ms, fails: false,
                    window: nil, written_by: nil, &extra)
      started_at = clock.iso8601
      outcome = {
        "klass" => klass,
        "started_at" => started_at,
        "status" => "success",
        # The real tracker only records timing on the success path; failed jobs
        # carry no duration/histogram entry, so the ledger mirrors that.
        "duration_ms" => fails ? nil : duration_ms,
        "bucket_index" => fails ? nil : bucket_index_for(duration_ms),
        "bucket_label" => fails ? nil : Sidekiq::Metrics::Histogram::LABELS[bucket_index_for(duration_ms)],
        "error" => nil,
        "attributed_window" => window,
        "written_by" => written_by
      }

      begin
        middleware.call(nil, { "class" => klass }, "default") do
          clock.advance_mono!(duration_ms) if duration_ms.positive?
          extra&.call
          raise RuntimeError, "synthetic failure for #{klass}" if fails
        end
      rescue RuntimeError => error
        outcome["status"] = "failed"
        outcome["error_class"] = error.class.name
        outcome["error"] = error.message
      end

      outcome["ended_at"] = clock.iso8601
      outcome
    end

    def bucket_index_for(ms)
      Sidekiq::Metrics::Histogram::BUCKET_INTERVALS.each_index do |index|
        return index if ms < Sidekiq::Metrics::Histogram::BUCKET_INTERVALS[index]
      end
      Sidekiq::Metrics::Histogram::BUCKET_INTERVALS.size - 1
    end

    def old_window_refresh(tracker, clock, redis, mode)
      intended = snapshot_payload(tracker)
      redis.phase = "write-w0-#{mode}"
      policy = FaultPolicy.new(mode: mode)
      redis.fault_policy = policy
      started_at = clock.iso8601

      begin
        count = tracker.flush(clock.now)
        {
          "label" => "old-window-W0",
          "at" => started_at,
          "flush_time" => clock.now.utc.iso8601,
          "outcome" => "ack_ok",
          "flushed_metric_pairs" => count,
          "intended_payload" => intended,
          "fault_policy" => policy.snapshot
        }
      rescue RecordingRedis::StorageNotAccepted => error
        {
          "label" => "old-window-W0",
          "at" => started_at,
          "flush_time" => clock.now.utc.iso8601,
          "outcome" => "storage_not_accepted",
          "error_class" => error.class.name,
          "error_message" => error.message,
          "intended_payload" => intended,
          "fault_policy" => policy.snapshot
        }
      rescue RecordingRedis::AckLost => error
        {
          "label" => "old-window-W0",
          "at" => started_at,
          "flush_time" => clock.now.utc.iso8601,
          "outcome" => "ack_lost",
          "error_class" => error.class.name,
          "error_message" => error.message,
          "intended_payload" => intended,
          "fault_policy" => policy.snapshot
        }
      ensure
        redis.fault_policy = nil
      end
    end

    def healthy_refresh(tracker, clock, redis, label)
      intended = snapshot_payload(tracker)
      redis.fault_policy = nil
      count = tracker.flush(clock.now)
      {
        "label" => label,
        "at" => clock.iso8601,
        "flush_time" => clock.now.utc.iso8601,
        "outcome" => "ack_ok",
        "flushed_metric_pairs" => count,
        "intended_payload" => intended
      }
    end

    def snapshot_payload(tracker)
      {
        "totals" => tracker.instance_variable_get(:@totals).dup,
        "jobs" => tracker.instance_variable_get(:@jobs).dup,
        "grams" => tracker.instance_variable_get(:@grams).transform_values do |histogram|
          histogram.buckets.map(&:value)
        end
      }
    end

    def read_back(pool, now)
      query = Sidekiq::Metrics::Query.new(pool: pool, now: now)
      top = query.top_jobs(minutes: 5)
      for_jobs = {}
      [KLASS_W0_OK, KLASS_CROSS, KLASS_W1_FAIL].each do |klass|
        result = query.for_job(klass, minutes: 5)
        job_result = result.job_results[klass]
        for_jobs[klass] = serialize_job_result(job_result)
      end

      {
        "query_at" => now.utc.iso8601,
        "granularity" => top.granularity.to_s,
        "starts_at" => top.starts_at.utc.iso8601,
        "ends_at" => top.ends_at.utc.iso8601,
        "top_jobs" => serialize_top(top),
        "for_jobs" => for_jobs,
        "marks" => top.marks.map do |mark|
          { "time" => mark.time.utc.iso8601, "label" => mark.label, "bucket" => mark.bucket }
        end
      }
    end

    def serialize_top(result)
      result.job_results.each_with_object({}) do |(klass, job_result), serialized|
        serialized[klass] = serialize_job_result(job_result)
      end
    end

    def serialize_job_result(job_result)
      series = job_result.series.each_with_object({}) do |(metric, buckets), out|
        out[metric] = buckets.each_with_object({}) { |(bucket, value), inner| inner[bucket] = value }
      end
      hist = job_result.hist.each_with_object({}) do |(bucket, values), out|
        out[bucket] = values.map(&:to_i)
      end
      totals = job_result.totals.each_with_object({}) { |(metric, value), out| out[metric] = value }
      {
        "granularity" => job_result.granularity.to_s,
        "series" => series,
        "hist" => hist,
        "totals" => totals,
        "total_avg_ms" => job_result.total_avg("ms").round(3),
        "series_avg_ms" => job_result.series_avg("ms").transform_values { |value| value.round(3) }
      }
    end

    def recover(mode:, tracker:, middleware:, clock:, redis:)
      if mode == :not_accepted
        # The W0 write was never accepted and ExecutionTracker#flush reset the
        # in-memory counters, so the only recovery is to re-observe/re-drive
        # the lost W0 sample through the real middleware and flush it with a
        # W0 timestamp against the healthy double.
        clock.set_now!(T_REDRIVE)
        redis.phase = "recovery-redrive-w0"
        redriven = execute_job(middleware, clock, KLASS_W0_OK, DURATION_W0_OK_MS,
                                window: "W0 03:04 (re-driven)",
                                written_by: "recovery W0 flush")
        clock.set_now!(T_W0_FLUSH)
        payload = snapshot_payload(tracker)
        redis.fault_policy = nil
        count = tracker.flush(clock.now)
        [
          {
            "action" => "redrive_w0_sample",
            "reason" => "storage_not_accepted lost the write and reset drained memory",
            "redriven_job" => redriven,
            "flush_time" => T_W0_FLUSH.utc.iso8601,
            "flushed_metric_pairs" => count,
            "payload" => payload
          }
        ]
      else
        # ack_lost: the store already holds W0. Read-back confirms it; replaying
        # HINCRBY / BITFIELD INCRBY would double-count because they are additive
        # and the write path has no idempotency key.
        [
          {
            "action" => "readback_confirm_only",
            "reason" => "ack was lost after apply; Query read-back is the recovery verdict",
            "do_not_replay" => true
          }
        ]
      end
    end

    # Builds the per-window comparison purely from the real Query read-back.
    def window_rows(readback)
      { W0_BUCKET => build_window_row("W0 03:04", W0_BUCKET, readback),
        W1_BUCKET => build_window_row("W1 03:05", W1_BUCKET, readback) }
    end

    def build_window_row(label, bucket, readback)
      row = {
        "label" => label,
        "bucket" => bucket,
        "p" => 0,
        "f" => 0,
        "success" => 0,
        "ms_sum" => 0,
        "avg_ms" => 0.0,
        "hist_total" => 0,
        "hist_by_label" => Sidekiq::Metrics::Histogram::LABELS.each_with_object({}) { |item, out| out[item] = 0 },
        "by_job" => {}
      }

      readback["for_jobs"].each do |klass, job_result|
        p = job_result["series"].dig("p", bucket).to_i
        f = job_result["series"].dig("f", bucket).to_i
        ms = job_result["series"].dig("ms", bucket).to_i
        # Query stores Histogram#fetch(...).reverse; restore LABELS order so
        # index i matches Histogram::LABELS[i] / BUCKET_INTERVALS[i].
        hist_in_label_order = (job_result["hist"][bucket] || Array.new(26, 0)).reverse
        hist_by_label = Sidekiq::Metrics::Histogram::LABELS.each_with_index
                        .each_with_object({}) do |(label, index), out|
          out[label] = hist_in_label_order[index].to_i
        end
        hist_total = hist_by_label.values.sum

        row["p"] += p
        row["f"] += f
        row["ms_sum"] += ms
        row["hist_total"] += hist_total
        hist_by_label.each { |bucket_label, count| row["hist_by_label"][bucket_label] += count }
        row["by_job"][klass] = {
          "p" => p, "f" => f, "ms" => ms,
          "success" => p - f,
          "hist_total" => hist_total,
          "hist_by_label" => hist_by_label.reject { |_, count| count.zero? }
        }
      end

      row["success"] = row["p"] - row["f"]
      row["avg_ms"] = row["success"].zero? ? 0.0 : (row["ms_sum"].to_f / row["success"]).round(2)
      row
    end

    def collect_checks(report)
      checks = []
      scenarios = report["scenarios"]

      scenarios.each do |mode, scenario|
        prefix = "#{mode}/"
        w0_inc = scenario["window_table"]["incident"][W0_BUCKET]
        w1_inc = scenario["window_table"]["incident"][W1_BUCKET]
        w0_rec = scenario["window_table"]["recovery"][W0_BUCKET]
        w1_rec = scenario["window_table"]["recovery"][W1_BUCKET]
        w0_refresh = scenario["refreshes"].first
        w1_refresh = scenario["refreshes"].last

        add_check(checks, prefix + "w1-crossing-sample-count",
                  w1_rec["p"] == 2,
                  "W1 p=#{w1_rec['p']} expected 2 (CrossBoundary success + NewWindowFail failure)")
        add_check(checks, prefix + "w1-failure-count",
                  w1_rec["f"] == 1,
                  "W1 f=#{w1_rec['f']} expected 1 (NewWindowFail)")
        add_check(checks, prefix + "w1-success-count",
                  w1_rec["success"] == 1,
                  "W1 success=#{w1_rec['success']} expected 1")
        add_check(checks, prefix + "w1-duration-ms",
                  w1_rec["ms_sum"] == DURATION_CROSS_MS,
                  "W1 ms_sum=#{w1_rec['ms_sum']} expected #{DURATION_CROSS_MS} (cross-boundary job only; failures untimed)")
        add_check(checks, prefix + "w1-histogram-335ms-bucket",
                  w1_rec["hist_by_label"]["335ms"] == 1,
                  "W1 hist[335ms]=#{w1_rec['hist_by_label']['335ms']} expected 1 (280ms -> bucket index 7)")
        add_check(checks, prefix + "w1-healthy-refresh-ack",
                  w1_refresh["outcome"] == "ack_ok",
                  "W1 refresh outcome=#{w1_refresh['outcome']}")
        add_check(checks, prefix + "crossing-ledger-bucket",
                  scenario["ledger"].find { |job| job["klass"] == KLASS_CROSS }["bucket_label"] == "335ms",
                  "CrossBoundary ledger bucket should be 335ms")
        add_check(checks, prefix + "failure-ledger-no-duration",
                  scenario["ledger"].find { |job| job["klass"] == KLASS_W1_FAIL }["status"] == "failed",
                  "NewWindowFail ledger status should be failed")

        if mode == "not_accepted"
          add_check(checks, prefix + "w0-fault-class",
                    w0_refresh["outcome"] == "storage_not_accepted",
                    "W0 refresh outcome=#{w0_refresh['outcome']} expected storage_not_accepted")
          add_check(checks, prefix + "w0-incident-empty",
                    w0_inc["p"] == 0 && w0_inc["ms_sum"] == 0 && w0_inc["hist_total"] == 0,
                    "W0 incident read-back p=#{w0_inc['p']} ms=#{w0_inc['ms_sum']} hist=#{w0_inc['hist_total']} expected all zero")
          add_check(checks, prefix + "w0-recovery-confirmed",
                    w0_rec["p"] == 1 && w0_rec["f"] == 0 && w0_rec["ms_sum"] == DURATION_W0_OK_MS &&
                    w0_rec["hist_by_label"]["20ms"] == 1,
                    "W0 recovery p=#{w0_rec['p']} ms=#{w0_rec['ms_sum']} hist[20ms]=#{w0_rec['hist_by_label']['20ms']}")
          add_check(checks, prefix + "w0-store-absent-after-fault",
                    scenario["store_after_w0_refresh"]["hashes"][W0_MINUTE_KEY].nil? &&
                    scenario["store_after_w0_refresh"]["bitfields"][W0_HIST_KEY].nil?,
                    "W0 minute/hist keys must not exist right after a rejected write")
          add_check(checks, prefix + "w0-mid-key-has-no-old-ok",
                    scenario["store_after_w0_refresh"]["hashes"][MID_KEY].nil? ||
                    !scenario["store_after_w0_refresh"]["hashes"][MID_KEY].key?("#{KLASS_W0_OK}|p"),
                    "the shared 10m key must not contain the rejected W0 sample")
          add_check(checks, prefix + "w0-commands-marked-rejected",
                    scenario["command_log"].any? { |entry| entry["command"] == "BITFIELD" && entry["applied"] == false },
                    "command log must preserve the rejected W0 BITFIELD attempt")
          add_check(checks, prefix + "recovery-redrive-step",
                    scenario["recovery_steps"].first["action"] == "redrive_w0_sample",
                    "mode A must redrive the lost W0 sample")
        else
          add_check(checks, prefix + "w0-fault-class",
                    w0_refresh["outcome"] == "ack_lost",
                    "W0 refresh outcome=#{w0_refresh['outcome']} expected ack_lost")
          add_check(checks, prefix + "w0-incident-confirmed-despite-lost-ack",
                    w0_inc["p"] == 1 && w0_inc["ms_sum"] == DURATION_W0_OK_MS &&
                    w0_inc["hist_by_label"]["20ms"] == 1,
                    "W0 incident p=#{w0_inc['p']} ms=#{w0_inc['ms_sum']} hist[20ms]=#{w0_inc['hist_by_label']['20ms']}")
          add_check(checks, prefix + "w0-recovery-stable",
                    w0_rec["p"] == 1 && w0_rec["ms_sum"] == DURATION_W0_OK_MS,
                    "W0 recovery p=#{w0_rec['p']} ms=#{w0_rec['ms_sum']} must stay single-counted")
          add_check(checks, prefix + "w0-store-accepted",
                    scenario["store_after_w0_refresh"]["hashes"][W0_MINUTE_KEY]&.dig("#{KLASS_W0_OK}|p") == "1" &&
                    scenario["store_after_w0_refresh"]["hashes"][W0_MINUTE_KEY]&.dig("#{KLASS_W0_OK}|ms") == DURATION_W0_OK_MS.to_s &&
                    scenario["store_after_w0_refresh"]["bitfields"][W0_HIST_KEY]&.first == 1,
                    "store must contain the applied W0 writes right after the lost ack")
          add_check(checks, prefix + "w0-short-pipeline-applied-then-ack-lost",
                    scenario["fault_events"].any? { |event| event["kind"] == "ack_lost" && event["store_applied"] == true },
                    "fault event must record applied-then-ack-lost")
          add_check(checks, prefix + "recovery-readback-only",
                    scenario["recovery_steps"].first["action"] == "readback_confirm_only",
                    "mode B must confirm via read-back and must not replay")
        end
      end

      checks
    end

    def add_check(checks, name, ok, detail)
      checks << { "name" => name, "ok" => !!ok, "detail" => detail }
    end

    def write_artifacts(report)
      FileUtils.mkdir_p(@output_root)
      File.write(File.join(@output_root, "run-manifest.json"),
                 JSON.pretty_generate("generated_at" => report["generated_at"],
                                     "checks" => report["checks"],
                                     "all_passed" => report["checks"].all? { |c| c["ok"] }))
      File.write(File.join(@output_root, "DRILL_REPORT.md"), report["report_markdown"])

      report["scenarios"].each do |mode, scenario|
        dir = File.join(@output_root, "scenario-#{mode}")
        FileUtils.mkdir_p(dir)
        File.write(File.join(dir, "scenario-summary.json"), JSON.pretty_generate(scenario))
        File.write(File.join(dir, "commands.jsonl"),
                   scenario["command_log"].map { |entry| JSON.generate(entry) }.join("\n") + "\n")
        File.write(File.join(dir, "redis-store.json"), JSON.pretty_generate(scenario["store"]))
        File.write(File.join(dir, "redis-store-after-w0-fault.json"),
                   JSON.pretty_generate(scenario["store_after_w0_refresh"]))
        File.write(File.join(dir, "query-incident.json"), JSON.pretty_generate(scenario["incident_query"]))
        File.write(File.join(dir, "query-recovery.json"), JSON.pretty_generate(scenario["recovery_query"]))
        File.write(File.join(dir, "job-ledger.json"), JSON.pretty_generate(scenario["ledger"]))
        File.write(File.join(dir, "refresh-events.json"), JSON.pretty_generate(scenario["refreshes"]))
        File.write(File.join(dir, "window-table.json"), JSON.pretty_generate(scenario["window_table"]))
        File.write(File.join(dir, "fault-events.json"), JSON.pretty_generate(scenario["fault_events"]))
      end
    end

    def print_summary(report)
      puts "=" * 78
      puts "Sidekiq 分钟指标窗口故障演练  (可控时钟 + 记录型 Redis 替身)"
      puts "=" * 78
      report["scenarios"].each do |mode, scenario|
        puts "\n[场景 #{mode}] #{scenario["fault_description"]}"
        scenario["refreshes"].each do |refresh|
          puts "  刷新 #{refresh["label"]} @ #{refresh["at"]} => #{refresh["outcome"]}"
        end
        table = scenario["window_table"]["recovery"]
        [W0_BUCKET, W1_BUCKET].each do |bucket|
          row = table[bucket]
          nonzero_hist = row["hist_by_label"].select { |_, count| count.positive? }
          puts "  #{row["label"]}: 样本p=#{row["p"]} 失败f=#{row["f"]} " \
               "成功=#{row["success"]} 耗时ms合计=#{row["ms_sum"]} 平均=#{row["avg_ms"]}ms " \
               "耗时桶=#{nonzero_hist.inspect}"
        end
      end

      puts "\n自检规则:"
      report["checks"].each do |check|
        puts "  #{check["ok"] ? "PASS" : "FAIL"}  #{check["name"]}  (#{check["detail"]})"
      end
      failed = report["checks"].count { |c| !c["ok"] }
      puts "\n#{failed.zero? ? "全部 #{report["checks"].size} 条演练断言通过" : "#{failed} 条断言失败"}"
      puts "产物目录: #{@output_root}"
    end
  end
end
