# frozen_string_literal: true
# Focused explicit-old-pool crossing check (same topology as t016/load.rb
# crossings). Used to compare the fixed pool against the pristine baseline.
require_relative 'harness'

T016::Db.setup_side!(T016::Config.side('old'), 'old')
T016::Db.setup_side!(T016::Config.side('new'), 'new')

old_conn = T016::Db.connect(T016::Config.side('old'))
new_conn = T016::Db.connect(T016::Config.side('new'))
old_proc = ->(&block) { block.call(old_conn) }
new_proc = ->(&block) { block.call(new_conn) }
old_tx_pool = Que::ConnectionPool.new(&old_proc)

violations = []
4.times do |i|
  outcome = i.even? ? 'rollback' : 'commit'
  biz = "CROSS-#{outcome.upcase}-#{i}-#{Process.pid}"
  routed = nil
  begin
    old_tx_pool.checkout do |tx|
      tx.execute('BEGIN')
      tx.execute('INSERT INTO archive_requests (biz_id, side, outcome, kind, peer) VALUES ($1,$2,$3,$4,$5)',
                 [biz, 'old', outcome, 'crossing', 9])
      Que.connection_proc = new_proc
      job = T016::ArchiveJob.enqueue(biz, side: 'old', peer: 9)
      routed = Que.execute('SELECT pg_backend_pid() AS pid').first[:pid]
      tx.execute(outcome == 'rollback' ? 'ROLLBACK' : 'COMMIT')
      puts "CROSS i=#{i} outcome=#{outcome} job_id=#{job.que_attrs[:id]} routed=#{routed} old_pid=#{old_conn.backend_pid}"
    end
  rescue => e
    violations << "#{biz} raised #{e.class}: #{e.message}"
  end

  old_jobs = old_conn.async_exec("SELECT count(*) n FROM que_jobs WHERE job_class=$1 AND args->>0=$2", [T016::ArchiveJob.name, biz]).first['n'].to_i
  new_jobs = new_conn.async_exec("SELECT count(*) n FROM que_jobs WHERE job_class=$1 AND args->>0=$2", [T016::ArchiveJob.name, biz]).first['n'].to_i
  old_biz = old_conn.async_exec('SELECT count(*) n FROM archive_requests WHERE biz_id=$1', [biz]).first['n'].to_i
  new_biz = new_conn.async_exec('SELECT count(*) n FROM archive_requests WHERE biz_id=$1', [biz]).first['n'].to_i
  puts "ARTIFACTS #{biz} old_jobs=#{old_jobs} new_jobs=#{new_jobs} old_biz=#{old_biz} new_biz=#{new_biz} routed_on_old=#{routed == old_conn.backend_pid}"

  if outcome == 'rollback'
    violations << "#{biz}: artifacts old_jobs=#{old_jobs} new_jobs=#{new_jobs} old_biz=#{old_biz} new_biz=#{new_biz}" if [old_jobs, new_jobs, old_biz, new_biz].any? { |n| n > 0 }
    violations << "#{biz}: enqueue was not routed to old tx" unless routed == old_conn.backend_pid
  else
    violations << "#{biz}: expected exactly 1 old job/biz, got jobs=#{old_jobs} biz=#{old_biz} new_jobs=#{new_jobs}" unless old_jobs == 1 && old_biz == 1 && new_jobs == 0 && new_biz == 0
    violations << "#{biz}: enqueue was not routed to old tx" unless routed == old_conn.backend_pid
  end
end

puts "CROSS_CHECK violations=#{violations.size}"
violations.each { |v| puts "VIOLATION #{v}" }
exit(violations.empty? ? 0 : 2)
