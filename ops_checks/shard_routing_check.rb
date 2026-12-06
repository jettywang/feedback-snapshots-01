# frozen_string_literal: true
#
# shard_routing_check.rb — 验证 Sequel 在同一进程、两个 shard 下
# prepared_statements 的生成 / 复用 / server 路由行为。
#
# 用法（在 sequel 仓库根目录）:
#   ruby -I lib ops_checks/shard_routing_check.rb
#
# 依赖: 仅需本仓库的 Sequel 与系统自带 sqlite3 CLI（用于回放核对）。

require 'sequel'
require 'tmpdir'
require 'open3'

$failures = []

def check(desc, actual, expected)
  ok = actual == expected
  $failures << desc unless ok
  puts "  #{ok ? 'PASS' : 'FAIL'} #{desc}"
  unless ok
    puts "       expected: #{expected.inspect}"
    puts "       actual:   #{actual.inspect}"
  end
  ok
end

# ---------------------------------------------------------------------------
# 1. 记录器：分别记录「每个连接上执行的 SQL（含 server）」和
#    「prepared statement 调用（语句名 + 绑定值 + dataset 上的 server 选项）」
# ---------------------------------------------------------------------------
EXEC_LOG = [] # {server:, sql:}
CALL_LOG = [] # {name:, server_opt:, bind:}

module ServerRecorder
  def _execute(conn, sql, opts = Sequel::OPTS, &block)
    EXEC_LOG << {server: conn.server, sql: sql}
    super
  end
end

# 注意：prepared statement 的调用链是 ArgumentMapper#call（emulated 与
# native 都经过它），它会遮蔽 PreparedStatementMethods#call，因此记录器
# 必须 prepend 到 ArgumentMapper，而不是 Sequel::Dataset。
module BindRecorder
  def call(bind_vars = Sequel::OPTS, &block)
    if (name = @opts[:prepared_statement_name])
      CALL_LOG << {name: name, server_opt: @opts[:server], bind: bind_vars}
    end
    super
  end
end
Sequel::Dataset::ArgumentMapper.prepend(BindRecorder)

# ---------------------------------------------------------------------------
# 2. 单进程、单 Database、两个 shard 的 mock
# ---------------------------------------------------------------------------
DB = Sequel.mock(servers: {shard_a: {}, shard_b: {}}, autoid: 1, numrows: 1)
DB.singleton_class.prepend(ServerRecorder)
DB.extension :server_block
# refresh 时按 WHERE id = N 返回一行，保证模型主键不变
DB.fetch = proc{|sql| {id: sql[/\bid\b\s*=\s*(\d+)/, 1].to_i, name: 'x', qty: 0}}

class Item < Sequel::Model(DB[:items])
  set_columns %i[id name qty]
  set_primary_key :id
  plugin :prepared_statements
end

def scenario(title)
  e0 = EXEC_LOG.length
  c0 = CALL_LOG.length
  puts "\n== #{title}"
  yield
  CALL_LOG[c0..].each do |c|
    puts "  call  #{c[:name]} server_opt=#{c[:server_opt].inspect} bind=#{c[:bind].inspect}"
  end
  EXEC_LOG[e0..].each do |e|
    puts "  exec  [#{e[:server]}] #{e[:sql]}"
  end
end

# ---------------------------------------------------------------------------
# 3. 场景
# ---------------------------------------------------------------------------
a = b = nil
scenario('S1 交错 create（相同字段集，两个 shard）') do
  DB.with_server(:shard_a) { a = Item.create(name: 'a1', qty: 1) { |i| i.id = 1 } }
  DB.with_server(:shard_b) { b = Item.create(name: 'b1', qty: 2) { |i| i.id = 2 } }
end

scenario('S2 交错 update（同一 statement 名，缓存命中仍按请求 server 路由）') do
  DB.with_server(:shard_a) { a.update(qty: 10) }
  DB.with_server(:shard_b) { b.update(qty: 20) }
end

scenario('S3 字段顺序不同（缓存键为排序后列名，结果一致）') do
  DB.with_server(:shard_a) { Item.create(name: 'a2', qty: 3) { |i| i.id = 3 } }
  DB.with_server(:shard_a) { Item.create(qty: 4, name: 'a3') { |i| i.id = 4 } }
end

scenario('S4 路由失误演示：with_server 指错 shard（语句名相同，落到错误库）') do
  DB.with_server(:shard_b) { a.update(qty: 11) } # a 的行在 shard_a，此更新落空
end

scenario('S5 显式 server 固定（with_server 无法覆盖）') do
  DB.with_server(:shard_b) { Item.dataset.server(:shard_a).insert(id: 5, name: 'pinned', qty: 9) }
  b.set_server(:shard_b)
  DB.with_server(:shard_a) { b.update(qty: 21) }
end

# ---------------------------------------------------------------------------
# 4. 记录断言
# ---------------------------------------------------------------------------
puts "\n== 记录断言"
insert_names = CALL_LOG.select{|c| c[:bind].is_a?(Hash) && c[:bind][:name]}.map{|c| c[:name]}.uniq
check('S1/S3 四次 create 复用同一 statement 名（缓存键不含 server、与字段顺序无关）',
      insert_names.length, 1)
check('S1 两个 shard 各收到一条 INSERT',
      EXEC_LOG.select{|e| e[:sql].start_with?('INSERT')}.map{|e| e[:server]}.first(2),
      %i[shard_a shard_b])
check('S2 update 缓存命中后仍按请求 server 路由',
      EXEC_LOG.select{|e| e[:sql].include?('qty = 10') || e[:sql].include?('qty = 20')}.map{|e| e[:server]},
      %i[shard_a shard_b])
s3_sqls = EXEC_LOG.select{|e| e[:sql].include?("'a2'") || e[:sql].include?("'a3'")}.map{|e| e[:sql]}
check('S3 字段顺序不同生成相同列序（列序按首次 prepare）',
      s3_sqls.map{|s| s[/INSERT INTO items \([^)]*\)/]}.uniq.length, 1)
check('S4 指错 shard 的 UPDATE 确实落到了 shard_b',
      EXEC_LOG.select{|e| e[:sql].include?('qty = 11')}.map{|e| e[:server]}, %i[shard_b])
check('S5 显式 server(:shard_a) 压过 with_server(:shard_b)',
      EXEC_LOG.select{|e| e[:sql].include?("'pinned'")}.map{|e| e[:server]}, %i[shard_a])
check('S5 实例 set_server(:shard_b) 压过 with_server(:shard_a)',
      EXEC_LOG.select{|e| e[:sql].include?('qty = 21')}.map{|e| e[:server]}, %i[shard_b])

# ---------------------------------------------------------------------------
# 5. 日志形态演示：log_connection_info 给每条日志加 (conn: N) 前缀，
#     同一 statement 名在不同 shard 的连接上对应不同 conn id。
#     （真实 Postgres 适配器中缓存命中时日志为 "EXECUTE smpsp_N" + 绑定值，
#       SQL 文本只在每个连接首次 PREPARE 时出现一次，见
#       lib/sequel/adapters/postgres.rb 的 execute_prepared_statement。）
# ---------------------------------------------------------------------------
puts "\n== 日志形态（log_connection_info）"
require 'stringio'
require 'logger'
exec_log_mark = EXEC_LOG.length # 本段演示语句不参与回放
log_io = StringIO.new
DB.loggers = [Logger.new(log_io)]
DB.log_connection_info = true
DB.with_server(:shard_a) { Item.dataset.server(:shard_a).where(id: 1).update(qty: 30) }
DB.with_server(:shard_b) { Item.dataset.server(:shard_b).where(id: 2).update(qty: 40) }
DB.loggers = []
log_io.string.each_line.grep(/UPDATE/) { |l| puts "  #{l.strip}" }
conn_ids = log_io.string.scan(/\(conn: (\d+)\).*UPDATE/).flatten.uniq
check('两个 shard 的 UPDATE 落在不同连接（conn id 不同）', conn_ids.length, 2)
EXEC_LOG.slice!(exec_log_mark..)

puts "\n== DB.prepared_statements（语句名 -> SQL，注意：不含 server）"
DB.prepared_statements.each { |name, ps| puts "  #{name}: #{ps.prepared_sql}" }

# ---------------------------------------------------------------------------
# 6. 回放：按实际 server 把 SQL 分别回放进两个本机 SQLite 库并核对读回
# ---------------------------------------------------------------------------
puts "\n== 回放到两个本机 SQLite 实例并核对"
Dir.mktmpdir('shard_replay') do |dir|
  results = {}
  %i[shard_a shard_b].each do |shard|
    dbfile = File.join(dir, "#{shard}.db")
    sqlfile = File.join(dir, "#{shard}.sql")
    stmts = ["CREATE TABLE items (id INTEGER PRIMARY KEY, name TEXT, qty INTEGER)"]
    stmts += EXEC_LOG.select{|e| e[:server] == shard}.map{|e| e[:sql]}
    File.write(sqlfile, stmts.map{|s| "#{s};"}.join("\n"))
    out, err, st = Open3.capture3('sqlite3', dbfile, ".read #{sqlfile}")
    unless st.success?
      $failures << "sqlite3 回放 #{shard} 失败"
      puts "  FAIL sqlite3 回放 #{shard}: #{err}"
    end
    rows, = Open3.capture2('sqlite3', '-separator', '|', dbfile,
                           'SELECT id, name, qty FROM items ORDER BY id')
    results[shard] = rows.lines.map(&:chomp)
    puts "  #{shard}: #{results[shard].inspect}"
  end

  check('shard_a 读回（S4 的 qty=11 落空，id=1 仍是 qty=10）',
        results[:shard_a],
        ['1|a1|10', '3|a2|3', '4|a3|4', '5|pinned|9'])
  check('shard_b 读回（S4 的 UPDATE id=1 在 shard_b 影响 0 行）',
        results[:shard_b],
        ['2|b1|21'])
end

puts "\n== 结果"
if $failures.empty?
  puts '全部检查通过'
else
  puts "#{$failures.length} 项失败:"
  $failures.each { |f| puts "  - #{f}" }
  exit 1
end
