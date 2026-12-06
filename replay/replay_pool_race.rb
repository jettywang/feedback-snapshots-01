# frozen_string_literal: true

# Replay of concurrent requests against Rack::Session::Pool (rack-session 2.1.x).
#
# Two requests share ONE public session id. Each request first LOADS the same
# session snapshot (the read branch), then a pair of latches forces them to
# COMMIT (write / renew / drop branches) in a chosen order. After both finish
# we inspect the three things that together determine what a client can see:
#
#   1. the public SID carried by each response Set-Cookie (or no cookie),
#   2. the real keys left inside the Pool hash (the actual store),
#   3. what the very next hop reads back when it presents the old/new cookie.
#
# A final control scenario runs the same app over two unrelated sessions to
# prove that different SIDs never clobber each other.
#
# Run:  ruby -Ilib replay/replay_pool_race.rb

require 'stringio'
require 'thread'
require 'rack/mock'
require 'rack/session/pool'
require 'rack/session/version'

SESSION_KEY = Rack::Session::Pool::DEFAULT_OPTIONS[:key]
SID_RE = /#{SESSION_KEY}=([0-9a-fA-F]+)/.freeze

# A one-shot gate. Queue#pop blocks until someone calls #open.
class Latch
  def initialize
    @queue = Queue.new
  end

  def open
    @queue << true
  end

  def await
    @queue.pop
  end
end

# Shared control block passed to both worker threads through the Rack env.
class RaceControl
  attr_reader :warnings

  def initialize
    @loaded = Queue.new
    @commits = Queue.new
    @warnings = []
    @warning_mutex = Mutex.new
    @latches = {}
  end

  def latch(role)
    @latches[role] ||= Latch.new
  end

  def signal_loaded(role)
    @loaded << role
  end

  def wait_both_loaded
    2.times.map { @loaded.pop }.sort
  end

  def record_commit(role)
    @commits << role
  end

  def commit_order
    @commits.size.times.map { @commits.pop }
  end

  # StringIO that also copies every middleware warning into @warnings.
  def rack_errors
    control = self
    StringIO.new.tap do |io|
      io.singleton_class.attr_accessor :control
      io.control = control
      def io.puts(*args)
        control.instance_variable_get(:@warning_mutex).synchronize do
          control.warnings.concat(args.map(&:to_s))
        end
        super
      end
    end
  end
end

def extract_sid(set_cookie)
  return nil if set_cookie.nil? || set_cookie.empty?
  match = Array(set_cookie).first.to_s.match(SID_RE)
  match && match[1]
end

# Same application logic for every request. It reads "pref" first (forcing the
# read/load branch), blocks on its latch, then mutates per role and optionally
# asks the middleware to renew or drop the session.
def build_app(control)
  lambda do |env|
    role = env['race.role']
    session = env['rack.session']

    seen_pref = session['pref']            # READ branch: forces load_session
    control.signal_loaded(role)
    control.latch(role).await              # hold until the harness releases it

    case role
    when :write
      session['pref'] = 'v2'
    when :renew
      session['pref'] = 'renewed'
      env['rack.session.options'][:renew] = true
    when :drop
      session['pref'] = 'dropped'
      env['rack.session.options'][:drop] = true
    when :control_a
      session['pref'] = 'A-v2'
    when :control_b
      session['pref'] = 'B-v2'
    else
      raise "unknown role #{role.inspect}"
    end

    control.record_commit(role)
    [200, { 'content-type' => 'text/plain' },
     ["role=#{role} saw_pref=#{seen_pref.inspect}"]]
  end
end

# Drive one full middleware request inside its own thread.
def run_request(pool, control, role, cookie)
  env = Rack::MockRequest.env_for(
    '/',
    'HTTP_COOKIE' => cookie.to_s,
    'race.role' => role,
    'rack.errors' => control.rack_errors
  )
  Thread.new do
    status, headers, body = pool.call(env)
    body.close if body.respond_to?(:close)
    {
      role: role,
      status: status,
      set_cookie: headers.is_a?(Hash) ? headers['set-cookie'] : nil,
      body: body.respond_to?(:each) ? nil : body
    }
  end
end

# Present a cookie and report the pref read on the next hop (no mutation).
def next_hop_read(pool, cookie, label)
  app = lambda do |env|
    pref = env['rack.session']['pref']
    sid = env['rack.session'].id
    public_sid = sid.is_a?(Rack::Session::SessionId) ? sid.public_id : sid
    env['race.result'] = [pref, public_sid]
    [200, {}, ['read']]
  end
  probe = Rack::Session::Pool.new(app)
  # Reuse the SAME underlying store so the probe sees the pool under test.
  probe.instance_variable_set(:@pool, pool.pool)
  probe.instance_variable_set(:@mutex, pool.mutex)
  env = Rack::MockRequest.env_for('/', 'HTTP_COOKIE' => cookie.to_s)
  probe.call(env)
  pref, sid_used = env['race.result']
  shown = (extract_sid(cookie) || cookie.to_s)[0, 12]
  puts "      next-hop[#{label}] presented=#{shown}... pref=#{pref.inspect} " \
       "sid_used=#{sid_used.to_s[0, 12]}..."
  pref
end

def print_pool(title, pool)
  puts "      #{title}: pool size=#{pool.pool.size}"
  pool.pool.each do |key, data|
    kind = key.start_with?('2::') ? 'private' : 'public '
    puts "        [#{kind}] #{key[0, 18]}... => #{data.inspect}"
  end
end

def banner(title)
  puts
  puts '=' * 80
  puts title
  puts '=' * 80
end

# Build the plain client-side Cookie header value for a public SID.
def client_cookie(public_sid)
  "#{SESSION_KEY}=#{public_sid}"
end

# Same-session race: :write vs a second role, released in `order`.
def same_session_scenario(name, second_role, order)
  banner(name)
  control = RaceControl.new
  pool = Rack::Session::Pool.new(build_app(control))

  # Seed pref=v1 through a dedicated seeder sharing this pool.
  seeder = Rack::Session::Pool.new(
    lambda { |env| env['rack.session']['pref'] = 'v1'; [200, {}, ['seed']] }
  )
  seed_env = Rack::MockRequest.env_for('/')
  _, seed_headers, = seeder.call(seed_env)
  cookie = seed_headers['set-cookie']
  old_sid = extract_sid(cookie)
  seeder.pool.each { |key, value| pool.pool[key] = value }
  puts "  seed: public SID=#{old_sid[0, 12]}... pref=v1"
  print_pool('after seed', pool)

  t_write = run_request(pool, control, :write, cookie)
  t_other = run_request(pool, control, second_role, cookie)

  puts '  waiting until BOTH requests have loaded the same snapshot...'
  puts "  loaded roles: #{control.wait_both_loaded.inspect}"

  order.each do |role|
    control.latch(role).open
    sleep 0.05 # give the released thread time to reach its commit branch
  end

  write_result = t_write.value
  other_result = t_other.value

  puts "  actual commit order : #{control.commit_order.inspect}"
  puts "  response(:write)    Set-Cookie: #{write_result[:set_cookie].inspect}"
  puts "  response(:#{second_role.to_s.ljust(5)}) Set-Cookie: #{other_result[:set_cookie].inspect}"
  puts "  middleware warnings : #{control.warnings.inspect}"
  print_pool('final store', pool)

  new_sid = extract_sid(other_result[:set_cookie])
  new_shown = new_sid ? new_sid[0, 12] : 'none'
  puts "  public SID: old=#{old_sid[0, 12]}... new=#{new_shown}..."

  puts '  --- next hop reads ---'
  next_hop_read(pool, client_cookie(old_sid), 'old cookie')
  next_hop_read(pool, client_cookie(new_sid), 'new cookie') if new_sid
end

# Two unrelated sessions committing concurrently: isolation control.
def unrelated_session_control
  banner('CONTROL: two UNRELATED sessions, same app, concurrent commits')
  control = RaceControl.new
  pool = Rack::Session::Pool.new(build_app(control))

  seeder_a = Rack::Session::Pool.new(
    lambda { |env| env['rack.session']['pref'] = 'A-v1'; [200, {}, ['a']] }
  )
  seeder_b = Rack::Session::Pool.new(
    lambda { |env| env['rack.session']['pref'] = 'B-v1'; [200, {}, ['b']] }
  )
  env_a = Rack::MockRequest.env_for('/')
  _, head_a, = seeder_a.call(env_a)
  env_b = Rack::MockRequest.env_for('/')
  _, head_b, = seeder_b.call(env_b)
  cookie_a = head_a['set-cookie']
  cookie_b = head_b['set-cookie']
  seeder_a.pool.each { |k, v| pool.pool[k] = v }
  seeder_b.pool.each { |k, v| pool.pool[k] = v }
  sid_a = extract_sid(cookie_a)
  sid_b = extract_sid(cookie_b)
  puts "  session A SID=#{sid_a[0, 12]}... pref=A-v1"
  puts "  session B SID=#{sid_b[0, 12]}... pref=B-v1"
  print_pool('after seed', pool)

  t_a = run_request(pool, control, :control_a, cookie_a)
  t_b = run_request(pool, control, :control_b, cookie_b)
  puts "  loaded roles: #{control.wait_both_loaded.inspect}"
  control.latch(:control_a).open
  sleep 0.05
  control.latch(:control_b).open
  ra = t_a.value
  rb = t_b.value
  puts "  commit order: #{control.commit_order.inspect}"
  puts "  A Set-Cookie: #{ra[:set_cookie].inspect}"
  puts "  B Set-Cookie: #{rb[:set_cookie].inspect}"
  print_pool('final store', pool)

  puts '  --- next hop reads ---'
  next_hop_read(pool, client_cookie(sid_a), 'session A ')
  next_hop_read(pool, client_cookie(sid_b), 'session B ')
end

puts 'Rack::Session::Pool concurrency replay'
puts "rack-session version: #{Rack::Session::VERSION rescue 'n/a'}"

same_session_scenario('SCENARIO 1: WRITE first, then RENEW', :renew, %i[write renew])
same_session_scenario('SCENARIO 2: RENEW first, then WRITE', :renew, %i[renew write])
same_session_scenario('SCENARIO 3: WRITE first, then DROP', :drop, %i[write drop])
same_session_scenario('SCENARIO 4: DROP first, then WRITE', :drop, %i[drop write])
unrelated_session_control
