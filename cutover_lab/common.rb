# frozen-string-literal: true
# Shared helpers for the SS-261208-T18 LISTEN/NOTIFY cutover exercise.
# All four lab peers run the same run_peer.rb entry point and branch on
# LAB_PEER; they coordinate through a small key/value table on the NEW
# Postgres instance and exchange artifacts through the mounted worktree.

require 'json'
require 'fileutils'
require 'securerandom'

LIB_DIR = File.expand_path('../lib', __dir__)
$LOAD_PATH.unshift(LIB_DIR) unless $LOAD_PATH.include?(LIB_DIR)
require 'sequel'
Sequel.extension(:pg_cutover_subscription)

module CutoverLab
  module_function

  TAG = ENV['LAB_EXPERIMENT'] || 'local'
  PEER = (ENV['LAB_PEER'] || '0').to_i
  PEERS = (ENV['LAB_PEERS'] || '1').to_i
  USER = ENV['LAB_USER'] || 'lab'
  PASSWORD = ENV['LAB_PASSWORD'] || 'lab'
  DB = ENV['LAB_DB'] || 'lab'

  def run_dir
    dir = File.expand_path("cutover_lab/runs/#{TAG}", Dir.pwd)
    FileUtils.mkdir_p(dir)
    dir
  end

  def artifact_path(name)
    File.join(run_dir, name)
  end

  def write_artifact(name, object)
    path = artifact_path(name)
    File.write(path, JSON.pretty_generate(object))
    path
  end

  def read_artifact(name)
    path = artifact_path(name)
    return nil unless File.file?(path)
    JSON.parse(File.read(path))
  rescue JSON::ParserError
    nil
  end

  def log(message)
    stamp = Time.now.utc.strftime('%H:%M:%S.%3N')
    puts "[peer#{PEER} #{stamp}] #{message}"
    $stdout.flush
  end

  def mono
    Process.clock_gettime(Process::CLOCK_MONOTONIC)
  end

  # Connection parameters for one side.  Listener roles use the
  # t18-listener-* application names so the final pg_stat_activity audit can
  # prove every old listener connection drained; writer/admin/coord roles
  # use t18-client-* names and are excluded from the listener audit.
  def source_spec(side, role, kind: 'listener')
    host = ENV["LAB_#{side}_HOST"]
    port = (ENV["LAB_#{side}_PORT"] || '5432').to_i
    raise "LAB_#{side}_HOST missing" if host.nil? || host.empty?
    {
      :adapter => :postgres,
      :host => host,
      :port => port,
      :database => DB,
      :user => USER,
      :password => PASSWORD,
      :connect_timeout => 10,
      :max_connections => 6,
      :driver_options => { :application_name => "t18-#{kind}-#{role}" }
    }
  end

  def client_db(side, app)
    spec = source_spec(side, app, :kind => 'client')
    spec[:max_connections] = 3
    db = Sequel.connect(spec)
    db.extension(:pg_cutover_subscription)
    db
  end

  def url(side, app)
    host = ENV["LAB_#{side}_HOST"]
    port = ENV["LAB_#{side}_PORT"] || '5432'
    "postgres://#{USER}:#{PASSWORD}@#{host}:#{port}/#{DB}"
  end

  # Coordination key/value store backed by the NEW database (the surviving
  # source after the old instance is retired).  All four peer containers
  # create this table on first use, so creation must survive the PostgreSQL
  # concurrent-CREATE catalog race (losers can get a unique violation on
  # pg_type_typname_nsp_index even with IF NOT EXISTS semantics).
  def coord_db
    @coord_db ||= begin
      db = client_db('NEW', 'coord')
      begin
        db.create_table?(:cutover_coord) do
          String :k, :primary_key => true
          String :v, :null => false, :default => ''
          Time :updated_at, :null => false, :default => Sequel.lit('clock_timestamp()')
        end
      rescue Sequel::DatabaseError => e
        unless e.message =~ /already exists|duplicate key|pg_type_typname|unique constraint|UniqueViolation/i
          raise
        end
        sleep(0.15)
      end
      db
    end
  end

  def coord_set(key, value)
    coord_db[:cutover_coord].insert_conflict(
      :target => :k,
      :update => { :v => value.to_s, :updated_at => Sequel::CURRENT_TIMESTAMP }
    ).insert(:k => key.to_s, :v => value.to_s)
  end

  def coord_get(key)
    row = coord_db[:cutover_coord].where(:k => key.to_s).first
    row ? row[:v] : nil
  rescue Sequel::DatabaseError => e
    # The coord table may not exist yet while peer 0 is provisioning.
    raise unless e.message =~ /does not exist|relation .* does not exist|undefined table/i
    nil
  end

  def coord_wait(key, timeout: 150, interval: 0.05)
    deadline = mono + timeout
    loop do
      value = coord_get(key)
      return value if value && !value.empty?
      if mono > deadline
        raise "coordination key #{key.inspect} was not set within #{timeout}s"
      end
      sleep(interval)
    end
  end

  def coord_wait_value(key, expected, timeout: 150)
    value = coord_wait(key, timeout: timeout)
    raise "coord #{key}=#{value.inspect}, expected #{expected.inspect}" unless value == expected
    value
  end

  # Poll a receipt row written by the CutoverSubscription for a boundary key.
  def wait_receipt(db, key, subscriber_id: nil, timeout: 25, interval: 0.05)
    deadline = mono + timeout
    loop do
      ds = db[:notification_receipts].where(:event_key => key.to_s)
      ds = ds.where(:subscriber_id => subscriber_id) if subscriber_id
      row = ds.order(:acked_at).last
      return row if row
      return nil if mono > deadline
      sleep(interval)
    end
  end

  def percentile(sorted_values, p)
    return nil if sorted_values.empty?
    values = sorted_values.sort
    index = ((p / 100.0) * (values.size - 1)).round
    values[index]
  end

  def stats_block(values_ms)
    sorted = values_ms.compact.sort
    {
      :samples => sorted.size,
      :p50_ms => percentile(sorted, 50)&.round(3),
      :p95_ms => percentile(sorted, 95)&.round(3),
      :p99_ms => percentile(sorted, 99)&.round(3),
      :max_ms => sorted.last&.round(3),
      :mean_ms => sorted.empty? ? nil : (sorted.sum / sorted.size).round(3)
    }
  end
end

# Small accumulator that prints and collects pass/fail criteria.
class CutoverReport
  attr_reader :checks, :lines

  def initialize(title)
    @title = title
    @checks = []
    @lines = []
  end

  def check(name, ok, detail = nil)
    ok = !!ok
    @checks << { :name => name, :ok => ok, :detail => detail ? detail.to_s : nil }
    line = "#{ok ? '[ok]  ' : '[FAIL]'} #{name}#{detail ? " — #{detail}" : ''}"
    @lines << line
    puts line
    $stdout.flush
    ok
  end

  def section(title)
    puts "\n== #{title} =="
    $stdout.flush
  end

  def passed?
    @checks.all? { |c| c[:ok] }
  end

  def fail_names
    @checks.reject { |c| c[:ok] }.map { |c| c[:name] }
  end

  def to_h
    { :title => @title, :tag => CutoverLab::TAG, :peer => CutoverLab::PEER,
      :passed => passed?, :checks => @checks }
  end

  def write_artifact(name = 'report.json')
    CutoverLab.write_artifact(name, to_h)
  end
end
