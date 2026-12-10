# frozen-string-literal: true

# Scenario service CLI for the FB-20261209-SS-W38 acceptance drill.
# Driven by acceptance/w38/accept.rb (and usable directly). Every mode runs
# under .feedback/ruby-env.sh so the repository Sequel lib is on $LOAD_PATH.

require 'sequel'
require 'json'
require 'fiddle'
require 'time'

def rss_peak_mib
  handle = Fiddle::Handle.new(nil)
  getrusage = Fiddle::Function.new(handle['getrusage'], [Fiddle::TYPE_INT, Fiddle::TYPE_VOIDP], Fiddle::TYPE_INT)
  rusage = Fiddle::Pointer.malloc(256)
  getrusage.call(0, rusage)
  maxrss = rusage.to_str(40).unpack('q*')[4]
  if RUBY_PLATFORM =~ /darwin/
    maxrss / (1024.0 * 1024.0)
  else
    maxrss / 1024.0
  end
end

def p99_ms(samples)
  sorted = samples.sort
  index = [(sorted.length * 0.99).ceil - 1, 0].max
  sorted[index]
end

def timed_ms
  start = Process.clock_gettime(Process::CLOCK_MONOTONIC)
  yield
  ((Process.clock_gettime(Process::CLOCK_MONOTONIC) - start) * 1000.0)
end

def build_pager(db, page_size, crash_after_page: nil)
  Sequel::SQLite::SnapshotPager.new(
    db,
    dataset: db[:history],
    order: [:sort_key, :id],
    identity: :biz_no,
    page_size: page_size,
    crash_after_page: crash_after_page
  )
end

def append_page_sink(path, run_id)
  lambda do |page|
    File.open(path, 'a') do |file|
      file.write(JSON.generate(run_id: run_id, page_seq: page.seq, rows: page.rows))
      file.write("\n")
      file.flush
    end
  end
end

mode = ARGV[0]
db_path = ARGV[1]
DB = Sequel.sqlite(db_path)

case mode
when 'run'
  run_id = ARGV[2]
  page_size = ARGV[3].to_i
  crash_arg = ARGV[4]
  output = ARGV[5]
  crash_after = crash_arg && crash_arg != '-' ? crash_arg.to_i : nil
  pager = build_pager(DB, page_size, crash_after_page: crash_after)
  result = pager.run(run_id, &append_page_sink(output, run_id))
  puts JSON.generate(status: result.status, run_id: result.run_id,
                     pages_delivered: result.pages_delivered, rows_delivered: result.rows_delivered,
                     token: result.token)

when 'resume'
  run_id = ARGV[2]
  output = ARGV[3]
  page_size = ARGV[4] ? ARGV[4].to_i : 7
  pager = build_pager(DB, page_size)
  sink = append_page_sink(output, run_id)
  result = pager.resume(run_id, &sink)
  puts JSON.generate(status: result.status, run_id: result.run_id,
                     pages_delivered: result.pages_delivered, rows_delivered: result.rows_delivered,
                     token: result.token, last_confirmed: result.last_confirmed, error: result.error)

when 'pin'
  seconds = ARGV[2].to_i
  DB.transaction do
    rows = DB[:history].order(:sort_key, :id).all
    puts JSON.generate(pinned: rows.map { |row| row[:biz_no] }, count: rows.size)
    $stdout.flush
    sleep(seconds)
  end

when 'updater'
  peer = ARGV[2].to_i
  seconds = ARGV[3].to_i
  deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + seconds
  round = 0
  while Process.clock_gettime(Process::CLOCK_MONOTONIC) < deadline
    round += 1
    # Each peer owns a disjoint id partition and moves its sort keys widely,
    # so rows cross page boundaries while the export holds its snapshot.
    ids = DB[:history].select_map(:id).select { |id| (id % 2) == peer }.sort
    ids.sample(2).each do |id|
      new_key = ((round * 97 + id * 37) % (ids.size * 12)) + 1
      DB.transaction do
        DB[:history].where(id: id).update(sort_key: new_key)
        DB[:update_audit].insert(peer: peer, biz_id: id, round: round, new_sort: new_key)
      end
    end
    sleep(0.008)
  end
  puts JSON.generate(updater: peer, rounds: round)

when 'checkpoint'
  cp_mode = ARGV[2] || 'PASSIVE'
  rows = DB.fetch("PRAGMA wal_checkpoint(#{cp_mode})").all
  puts JSON.generate(checkpoint: cp_mode, rows: rows)

when 'view_dump'
  # Independent oracle: reopen a run token through the bridge and dump the
  # exact ordered rows of that transaction view.
  run_id = ARGV[2]
  run = DB[:sequel_w38_export_runs].where(run_id: run_id).first
  reader = Sequel::SQLite::SnapshotReader.open(db_path)
  reader.reopen_token!(run[:token], run_id: run_id)
  rows = reader.fetch_rows('SELECT id, biz_no, sort_key, payload FROM history ORDER BY sort_key, id')
  reader.close
  puts JSON.generate(run_id: run_id, token: run[:token], rows: rows)

when 'current_dump'
  reader = Sequel::SQLite::SnapshotReader.open(db_path)
  rows = reader.fetch_rows('SELECT id, biz_no, sort_key, payload FROM history ORDER BY sort_key, id')
  reader.close
  puts JSON.generate(rows: rows)

when 'perf'
  page_size = ARGV[2].to_i
  pager = build_pager(DB, page_size)
  count = 0
  checksum = 0
  export_ms = timed_ms do
    pager.run('perf-export') do |page|
      count += page.rows.size
      checksum += page.rows.sum { |row| row[:id].to_i }
    end
  end
  # ru_maxrss sampled immediately after the streaming export isolates the
  # export's own high-water mark from the latency-probe churn below.
  export_peak_rss = rss_peak_mib
  reader = Sequel::SQLite::SnapshotReader.open(db_path)
  page_samples = []
  20.times { reader.fetch_rows("SELECT * FROM history ORDER BY sort_key, id LIMIT #{page_size}") }
  300.times { page_samples << timed_ms { reader.fetch_rows("SELECT * FROM history ORDER BY sort_key, id LIMIT #{page_size}") } }
  reader.close
  health_samples = []
  20.times { pager.health(run_id: 'perf-export') }
  300.times { health_samples << timed_ms { pager.health(run_id: 'perf-export') } }
  final_peak_rss = rss_peak_mib
  puts JSON.generate(
    mode: 'perf', rows: count, checksum: checksum, page_size: page_size,
    export_seconds: (export_ms / 1000.0).round(3),
    page_p99_ms: p99_ms(page_samples).round(3),
    health_p99_ms: p99_ms(health_samples).round(3),
    export_peak_rss_mib: export_peak_rss.round(2),
    peak_rss_mib: final_peak_rss.round(2)
  )

when 'baseline'
  DB.run('SELECT 1')
  puts JSON.generate(mode: 'baseline', peak_rss_mib: rss_peak_mib.round(2))

else
  warn "unknown mode #{mode}"
  exit 2
end

DB.disconnect
