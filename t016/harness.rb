# frozen_string_literal: true
# Shared helpers for the T016 two-library cutover acceptance harness.
require 'pg'
require 'json'
require 'fileutils'
require 'que'

module T016
  module Config
    module_function

    def side(name)
      host = ENV.fetch("LAB_#{name.upcase}_HOST")
      port = ENV.fetch("LAB_#{name.upcase}_PORT").to_i
      {
        host:     host,
        port:     port,
        user:     ENV.fetch('LAB_USER', 'lab'),
        password: ENV.fetch('LAB_PASSWORD', 'lab'),
        dbname:   ENV.fetch('LAB_DB', 'lab'),
      }
    end

    def state_dir
      dir = File.join(__dir__, 'state')
      FileUtils.mkdir_p(dir)
      dir
    end

    def peer
      ENV.fetch('LAB_PEER', '0').to_i
    end

    def peers
      ENV.fetch('LAB_PEERS', '3').to_i
    end

    def duration
      ENV.fetch('T016_SECONDS', '20').to_i
    end

    def cutover_at
      ENV.fetch('T016_CUTOVER_AT', '8').to_f
    end
  end

  module Db
    module_function

    def connect(cfg)
      PG::Connection.open(cfg).tap { |c| c.async_exec('SET client_min_messages TO warning') }
    end

    def migrate_que!(conn)
      pool = Que::ConnectionPool.new { |&block| block.call(conn) }
      Que.pool = pool
      Que::Migrations.migrate!(version: Que::Migrations::CURRENT_VERSION)
    end

    def create_app_schema!(conn)
      conn.async_exec(<<~SQL)
        CREATE TABLE IF NOT EXISTS archive_requests (
          biz_id    text PRIMARY KEY,
          side      text NOT NULL,
          outcome   text NOT NULL,
          kind      text NOT NULL,
          peer      integer NOT NULL,
          created_at timestamptz NOT NULL DEFAULT now()
        )
      SQL
      conn.async_exec(<<~SQL)
        CREATE TABLE IF NOT EXISTS archive_runs (
          biz_id text PRIMARY KEY,
          side   text NOT NULL,
          peer   integer NOT NULL,
          ran_at timestamptz NOT NULL DEFAULT now()
        )
      SQL
    end

    def setup_side!(cfg, name)
      conn = connect(cfg)
      migrate_que!(conn)
      create_app_schema!(conn)
      conn.close
      puts "SETUP_OK #{name} #{cfg[:host]}:#{cfg[:port]}"
    end

    def wait_for_ready(timeout: 90)
      deadline = Process.clock_gettime(Process::CLOCK_MONOTONIC) + timeout
      loop do
        begin
          old = connect(Config.side('old'))
          new = connect(Config.side('new'))
          old.async_exec('SELECT 1 FROM que_jobs LIMIT 1')
          new.async_exec('SELECT 1 FROM que_jobs LIMIT 1')
          old.async_exec('SELECT 1 FROM archive_requests LIMIT 1')
          new.async_exec('SELECT 1 FROM archive_requests LIMIT 1')
          old.close; new.close
          return
        rescue PG::Error
          sleep 0.25
          raise 'schema readiness timeout' if Process.clock_gettime(Process::CLOCK_MONOTONIC) > deadline
        end
      end
    end

    def percentile(sorted, p)
      return 0.0 if sorted.empty?
      idx = (p / 100.0 * sorted.length).ceil - 1
      sorted[[idx, 0].max]
    end
  end

  class ArchiveJob < Que::Job
    def run(biz_id, side: nil, peer: nil)
      Que.execute(
        'INSERT INTO archive_runs (biz_id, side, peer) VALUES ($1, $2, $3) ' \
        'ON CONFLICT (biz_id) DO NOTHING',
        [biz_id, side.to_s, peer.to_i],
      )
    end
  end

  module Report
    module_function

    def write_json_atomic(path, payload)
      tmp = "#{path}.tmp-#{Process.pid}-#{Thread.current.object_id}"
      File.write(tmp, JSON.generate(payload))
      File.rename(tmp, path)
    end

    def append_ledger(peer_index, entry)
      path = File.join(Config.state_dir, "ledger-#{peer_index}.jsonl")
      File.open(path, 'a') { |f| f.flock(File::LOCK_EX); f.puts(JSON.generate(entry)); f.flock(File::LOCK_UN) }
    end

    def read_ledgers
      (0...Config.peers).map do |i|
        path = File.join(Config.state_dir, "ledger-#{i}.jsonl")
        next [] unless File.file?(path)
        File.readlines(path).filter_map { |line| JSON.parse(line) rescue nil }
      end.flatten
    end
  end
end
