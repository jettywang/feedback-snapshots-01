# frozen_string_literal: true

# Runnable capacity & migration assessment for moving high-volume ordinary
# preferences out of Rack::Session::Cookie into server-side storage.
#
# Run from the repository root:
#   capacity-eval/run.sh
# or:
#   .feedback/bundle-env exec ruby capacity-eval/run_eval.rb
#
# Writes capacity-eval/results/assessment.json and prints a Chinese report.

require 'json'
require 'stringio'
require 'fileutils'
require 'openssl'
require 'base64'
require 'digest'
require 'uri'
require 'rack'
require 'rack/mock'
require 'rack/utils'

ROOT = File.expand_path('..', __dir__)
$LOAD_PATH.unshift(File.join(ROOT, 'lib'))

require_relative File.join(ROOT, 'lib/rack/session/cookie')
require_relative File.join(ROOT, 'lib/rack/session/pool')
require_relative File.join(ROOT, 'lib/rack/session/version')

require_relative 'pref_datasets'
require_relative 'jar'
require_relative 'local_app'

include CapacityEval

KEY = PrefDatasets::KEY
GATE = PrefDatasets::GATE_VALUE_LIMIT
OUT_DIR = File.join(__dir__, 'results')
FileUtils.mkdir_p(OUT_DIR)

failures = []
def check!(condition, message)
  puts "  ASSERT FAIL: #{message}" unless condition
  $failures ||= []
  $failures << message unless condition
end

def sha_json(object)
  Digest::SHA256.hexdigest(JSON.generate(object))
end

def json_body(response)
  JSON.parse(response.body)
rescue JSON::ParserError
  { '_raw' => response.body.to_s[0, 300] }
end

def do_get(stack, path, cookie_header: nil, errors: nil)
  errors ||= StringIO.new
  opts = { 'rack.errors' => errors }
  opts['HTTP_COOKIE'] = cookie_header if cookie_header && !cookie_header.empty?
  response = Rack::MockRequest.new(stack).get(path, opts)
  { response: response, errors_text: errors.string }
end

# ---------------------------------------------------------------------------
# Layer sizing helpers
# ---------------------------------------------------------------------------

SID64 = '0' * PrefDatasets::SID_LENGTH

def normalized_session(prefs, sid: SID64)
  { 'session_id' => sid, 'prefs' => prefs }
end

def encryptor(**opts)
  Rack::Session::Encryptor.new(PrefDatasets::NEW_SECRET, { purpose: KEY }.merge(opts))
end

# Size of the production-default V2/Marshal/pad32 cookie value for a payload.
def l2_prod_bytes(prefs)
  encryptor.encrypt(normalized_session(prefs)).bytesize
end

# Full default Set-Cookie header line (Rack escaping + path + HttpOnly),
# exactly what Rack::Session::Cookie emits with its DEFAULT_OPTIONS.
def default_wire_line(token)
  Rack::Utils.set_cookie_header(KEY, { value: token, path: '/', httponly: true })
end

def layer_rows_for(group, dataset, real_measurement: nil)
  session = normalized_session(dataset)
  marshal_bytes = Marshal.dump(session).bytesize
  json_bytes = JSON.generate(session).bytesize
  b64 = Base64.strict_encode64(Marshal.dump(session))
  legacy_signed = PrefDatasets.legacy_signed_cookie_value(session, PrefDatasets::LEGACY_SECRET)

  token_v2_m = encryptor.encrypt(session)
  token_v2_j = encryptor(serialize_json: true).encrypt(session)
  token_v2_nopad = encryptor(pad_size: nil).encrypt(session)
  token_v1_m = encryptor(mode: :v1).encrypt(session)

  wire_prod = default_wire_line(token_v2_m)

  rows = [
    { id: 'L0_ui_chars', layer: '界面长度（字符数，非字节）', bytes: PrefDatasets.ui_chars(dataset), unit: 'chars' },
    { id: 'L0_utf8_bytes', layer: '字符串叶子 UTF-8 字节合计', bytes: PrefDatasets.utf8_bytes(dataset) },
    { id: 'L1_marshal_prefs', layer: 'Marshal.dump(偏好对象)', bytes: Marshal.dump(dataset).bytesize },
    { id: 'L1_json_prefs', layer: 'JSON.generate(偏好对象)', bytes: JSON.generate(dataset).bytesize },
    { id: 'L1_marshal_session', layer: 'Marshal.dump(完整会话哈希, 字符串 sid)', bytes: marshal_bytes },
    { id: 'L1_json_session', layer: 'JSON.generate(完整会话哈希, 字符串 sid)', bytes: json_bytes },
    { id: 'L2_legacy_b64marshal', layer: '旧无签名 Base64::Marshal 值', bytes: b64.bytesize },
    { id: 'L2_legacy_hmac_sha1', layer: '旧 HMAC-SHA1 签名令牌 b64--digest', bytes: legacy_signed.bytesize },
    { id: 'L2_v2_marshal_pad32', layer: '新 V2 AES-256-GCM + Marshal + pad32（生产默认）', bytes: token_v2_m.bytesize },
    { id: 'L2_v2_json_pad32', layer: '新 V2 AES-256-GCM + JSON + pad32', bytes: token_v2_j.bytesize },
    { id: 'L2_v2_marshal_nopad', layer: '新 V2 + Marshal + 关闭填充 (pad_size:nil)', bytes: token_v2_nopad.bytesize },
    { id: 'L2_v1_marshal_pad32', layer: '新 V1 AES-256-CTR+HMAC + Marshal + pad32', bytes: token_v1_m.bytesize },
    { id: 'L3_wire_line_encoded', layer: '默认属性 Set-Cookie 头行（含 Rack 转义/name/属性）', bytes: wire_prod.bytesize }
  ]

  if real_measurement
    rows << { id: 'L1_marshal_real_session', layer: '真实请求 write_session 收到的会话哈希 Marshal 字节',
              bytes: real_measurement[:marshal_session_bytes] }
    rows << { id: 'L1_json_real_session', layer: '真实请求会话哈希 JSON 字节（SessionId 对象）',
              bytes: real_measurement[:json_session_bytes] }
  end
  rows
end

# Probe one /prefs/set run through a fresh production Cookie stack.
def probe(group, u)
  errors = StringIO.new
  app = CapacityEval::PrefApp.new
  stack = CapacityEval::MeasuringCookie.new(app, key: KEY, secrets: [PrefDatasets::NEW_SECRET])
  result = do_get(stack, "/prefs/set?group=#{group}&u=#{u}", errors: errors)
  meas = stack.last_measurement
  line = Jar.session_line(result[:response].headers, KEY)
  body = json_body(result[:response])
  {
    u: u,
    ui_chars: body['actual_ui_chars'],
    encoded_bytes: meas && meas[:encoded_bytes],
    gate_passed: meas && meas[:gate_passed],
    emitted: meas && meas[:cookie_emitted],
    line_bytes: line && line.bytesize,
    errors: result[:errors_text],
    body: body
  }
end

# Largest UI target for which the group still emits a session cookie.
def max_fitting_u(group)
  lo = 64
  hi = 64
  return nil unless probe(group, lo)[:line_bytes]

  loop do
    hi *= 2
    r = probe(group, hi)
    if r[:line_bytes].nil? || !r[:gate_passed]
      break
    end
    lo = hi
    break if hi > 65_536
  end
  while hi - lo > 1
    mid = (lo + hi) / 2
    r = probe(group, mid)
    if r[:line_bytes] && r[:gate_passed]
      lo = mid
    else
      hi = mid
    end
  end
  lo
end

# ---------------------------------------------------------------------------
# Headline end-to-end Cookie flow (success or failure) with full jar chain.
# ---------------------------------------------------------------------------

def run_cookie_set_flow(group, u, drop: nil, stack_options: nil, label: 'flow')
  app = CapacityEval::PrefApp.new
  opts = { key: KEY, secrets: [PrefDatasets::NEW_SECRET] }.merge(stack_options || {})
  stack = CapacityEval::MeasuringCookie.new(app, opts)

  drop_fields = Array(drop).flat_map { |field| field.to_s.split(',') }.map(&:strip).reject(&:empty?)

  path = "/prefs/set?group=#{group}&u=#{u}"
  path += "&drop=#{URI.encode_www_form_component(drop_fields.join(','))}" unless drop_fields.empty?

  first = do_get(stack, path)
  resp1 = first[:response]
  body1 = json_body(resp1)
  meas1 = stack.last_measurement

  lines1 = Jar.set_cookie_lines(resp1.headers)
  session_line1 = Jar.session_line(resp1.headers, KEY)
  jar1 = Jar.from_response(resp1.headers)

  flow = {
    label: label,
    group: group,
    u: u,
    drop: drop_fields,
    status1: resp1.status,
    body1: body1,
    errors1: first[:errors_text],
    measurement1: meas1,
    set_cookie_lines1: lines1.map { |line| { line: line, bytes: line.bytesize } },
    session_line_present1: !session_line1.nil?,
    session_line_bytes1: session_line1&.bytesize,
    jar1: jar1,
    app_csrf: app.csrf_token
  }

  if session_line1
    wire_value = Jar.wire_value(resp1.headers, KEY)
    l2_real = Rack::Utils.unescape(wire_value)
    flow[:session_wire_value_bytes] = wire_value.bytesize
    flow[:session_l2_real_bytes] = l2_real.bytesize
    flow[:name_plus_wire_value_bytes] = KEY.bytesize + 1 + wire_value.bytesize
    flow[:wire_line_full] = session_line1
    flow[:attributes_suffix_bytes] = session_line1.split('=', 2).last.split(';', 2).last.to_s.bytesize + 1 # ';' handling below
    decrypted = stack.encryptors.first.decrypt(l2_real)
    flow[:decrypt_ok] = true
    flow[:decrypted_prefs_sha] = sha_json(decrypted['prefs'])

    expected = PrefDatasets.build(group, u)
    drop_fields.each { |field| expected.delete(field) }
    flow[:roundtrip_payload_match] = decrypted['prefs'] == expected
    check!(flow[:roundtrip_payload_match], "#{label}: decrypted prefs != dataset")

    # Second request: browser echoes the whole jar (session + sibling cookie).
    cookie_header = Jar.cookie_header(jar1)
    second = do_get(stack, '/prefs/get', cookie_header: cookie_header)
    resp2 = second[:response]
    body2 = json_body(resp2)
    lines2 = Jar.set_cookie_lines(resp2.headers)
    session_line2 = Jar.session_line(resp2.headers, KEY)

    flow[:cookie_header_next_bytes] = cookie_header.bytesize
    flow[:cookie_header_session_only_bytes] = "#{KEY}=#{jar1[KEY]}".bytesize
    flow[:request_cookie_header_line_bytes] = Jar.header_line('Cookie', cookie_header).bytesize
    flow[:status2] = resp2.status
    flow[:body2_sha] = body2['sha256']
    flow[:next_value_match] = body2['sha256'] == body1['sha256']
    flow[:next_has_prefs] = body2['has_prefs']
    flow[:errors2] = second[:errors_text]
    flow[:set_cookie_lines2] = lines2.map { |line| { line: line, bytes: line.bytesize } }
    flow[:session_line_bytes2] = session_line2&.bytesize
    flow[:session_rotated] = session_line2 && session_line2 != session_line1

    check!(flow[:next_value_match], "#{label}: next fetch value mismatch")
    check!(resp2.status == 200, "#{label}: second request status #{resp2.status}")
  else
    # Capacity failure: no session cookie was issued. The browser keeps only
    # the sibling cookie and the next fetch sees an empty session.
    cookie_header = Jar.cookie_header(jar1)
    second = do_get(stack, '/prefs/get', cookie_header: cookie_header.empty? ? nil : cookie_header)
    body2 = json_body(second[:response])
    flow[:cookie_header_next_bytes] = cookie_header.bytesize
    flow[:status2] = second[:response].status
    flow[:next_has_prefs] = body2['has_prefs']
    flow[:next_body] = body2
    flow[:errors2] = second[:errors_text]
    flow[:set_cookie_lines2] = Jar.set_cookie_lines(second[:response].headers).map { |l| { line: l, bytes: l.bytesize } }

    check!(first[:errors_text].include?('data size exceeds 4K'), "#{label}: missing 4K warning")
    check!(first[:errors_text].include?('failed to save session'), "#{label}: missing save-failure warning")
    check!(body2['has_prefs'] == false, "#{label}: expected empty next session after drop")
  end

  flow[:response_header_block_bytes1] = render_header_block(resp1.headers, resp1.status)
  flow
end

def render_header_block(headers, status)
  block = "HTTP/1.1 #{status} OK\r\n"
  headers.each do |key, value|
    label = key.to_s.downcase == 'set-cookie' ? 'Set-Cookie' : key.to_s
    Array(value).each { |v| block << "#{label}: #{v}\r\n" }
  end
  block << "\r\n"
  block.bytesize
end

# ---------------------------------------------------------------------------
# Migration: legacy HMAC cookie read -> re-sign with new encrypted cookie
# ---------------------------------------------------------------------------

def run_migration_ok(ui_u)
  prefs = PrefDatasets.build('a', ui_u)
  legacy_sid = 'm' * PrefDatasets::SID_LENGTH
  session_hash = { 'session_id' => legacy_sid, 'prefs' => prefs }
  old_token = PrefDatasets.legacy_signed_cookie_value(session_hash, PrefDatasets::LEGACY_SECRET)

  app = CapacityEval::PrefApp.new
  stack = CapacityEval::MeasuringCookie.new(
    app,
    key: KEY,
    secrets: [PrefDatasets::NEW_SECRET],
    legacy_hmac_secret: PrefDatasets::LEGACY_SECRET,
    legacy_hmac: 'SHA1'
  )

  escaped_old = Rack::Utils.escape(old_token)
  req1_cookie = "#{KEY}=#{escaped_old}"
  first = do_get(stack, '/prefs/get', cookie_header: req1_cookie)
  resp1 = first[:response]
  body1 = json_body(resp1)
  lines1 = Jar.set_cookie_lines(resp1.headers)
  session_line1 = Jar.session_line(resp1.headers, KEY)
  jar1 = Jar.from_response(resp1.headers)

  expected_sha = sha_json(prefs)
  flow = {
    kind: 'migration_ok',
    payload_ui_chars: PrefDatasets.ui_chars(prefs),
    old_token_bytes: old_token.bytesize,
    old_escaped_wire_bytes: escaped_old.bytesize,
    old_wire_line_guess_bytes: default_wire_line(old_token).bytesize,
    errors1: first[:errors_text],
    status1: resp1.status,
    legacy_read_sha_match: body1['sha256'] == expected_sha,
    set_cookie_lines1: lines1.map { |l| { line: l, bytes: l.bytesize } },
    renewed_session_present: !session_line1.nil?
  }
  check!(flow[:legacy_read_sha_match], 'migration_ok: legacy cookie not read back correctly')

  if session_line1
    wire_value = Jar.wire_value(resp1.headers, KEY)
    new_l2 = Rack::Utils.unescape(wire_value)
    decrypted = stack.encryptors.first.decrypt(new_l2)
    flow[:new_l2_real_bytes] = new_l2.bytesize
    flow[:new_wire_line_bytes] = session_line1.bytesize
    flow[:name_plus_new_wire_bytes] = KEY.bytesize + 1 + wire_value.bytesize
    flow[:resigned_prefs_match] = decrypted['prefs'] == prefs
    check!(flow[:resigned_prefs_match], 'migration_ok: re-signed payload mismatch')
    check!(new_l2.bytesize <= GATE, 'migration_ok: renewed cookie over gate')

    cookie_header = Jar.cookie_header(jar1)
    second = do_get(stack, '/prefs/get', cookie_header: cookie_header)
    body2 = json_body(second[:response])
    lines2 = Jar.set_cookie_lines(second[:response].headers)
    flow[:next_cookie_header_bytes] = cookie_header.bytesize
    flow[:next_fetch_sha_match] = body2['sha256'] == expected_sha
    flow[:errors2] = second[:errors_text]
    flow[:set_cookie_lines2] = lines2.map { |l| { line: l, bytes: l.bytesize } }
    check!(flow[:next_fetch_sha_match], 'migration_ok: value not retrieved after renewal')
  end
  flow
end

def migration_window_scale
  (1..400).map do |scale|
    prefs = PrefDatasets.migration_payload(scale)
    h = { 'session_id' => 'm' * PrefDatasets::SID_LENGTH, 'prefs' => prefs }
    old_token = PrefDatasets.legacy_signed_cookie_value(h, PrefDatasets::LEGACY_SECRET)
    new_token = encryptor.encrypt(h)
    [scale, old_token.bytesize, new_token.bytesize]
  end
  .select { |_s, old_b, new_b| old_b <= GATE && new_b > GATE }
  .max_by { |_s, old_b, _n| old_b }
end

def run_migration_over(window)
  scale, old_expected, new_expected = window
  prefs = PrefDatasets.migration_payload(scale)
  legacy_sid = 'm' * PrefDatasets::SID_LENGTH
  session_hash = { 'session_id' => legacy_sid, 'prefs' => prefs }
  old_token = PrefDatasets.legacy_signed_cookie_value(session_hash, PrefDatasets::LEGACY_SECRET)
  expected_sha = sha_json(prefs)

  app = CapacityEval::PrefApp.new
  stack = CapacityEval::MeasuringCookie.new(
    app, key: KEY, secrets: [PrefDatasets::NEW_SECRET],
    legacy_hmac_secret: PrefDatasets::LEGACY_SECRET, legacy_hmac: 'SHA1'
  )

  escaped_old = Rack::Utils.escape(old_token)
  first = do_get(stack, '/prefs/get', cookie_header: "#{KEY}=#{escaped_old}")
  resp1 = first[:response]
  body1 = json_body(resp1)
  lines1 = Jar.set_cookie_lines(resp1.headers)
  session_line1 = Jar.session_line(resp1.headers, KEY)

  flow = {
    kind: 'migration_over',
    scale: scale,
    window_expected_old_bytes: old_expected,
    window_expected_new_bytes: new_expected,
    old_token_bytes: old_token.bytesize,
    old_escaped_wire_bytes: escaped_old.bytesize,
    old_wire_line_guess_bytes: default_wire_line(old_token).bytesize,
    status1: resp1.status,
    legacy_read_sha_match: body1['sha256'] == expected_sha,
    errors1: first[:errors_text],
    renewed_session_present: !session_line1.nil?,
    set_cookie_lines1: lines1.map { |l| { line: l, bytes: l.bytesize } }
  }
  check!(flow[:legacy_read_sha_match], 'migration_over: legacy read failed')
  check!(session_line1.nil?, 'migration_over: expected renewal to be dropped by gate')
  check!(first[:errors_text].include?('data size exceeds 4K'), 'migration_over: no 4K warning')

  # Browser still holds the OLD legacy cookie (no replacement Set-Cookie).
  old_jar_header = "#{KEY}=#{escaped_old}; csrf_token=#{app.csrf_token}"
  second = do_get(stack, '/prefs/get', cookie_header: old_jar_header)
  body2 = json_body(second[:response])
  flow[:legacy_retry_sha_match] = body2['sha256'] == expected_sha
  flow[:legacy_retry_still_readable] = body2['has_prefs'] == true
  flow[:errors2] = second[:errors_text]
  check!(flow[:legacy_retry_still_readable], 'migration_over: old cookie no longer readable on retry')

  # Cutover: legacy HMAC config removed; only new encryptors remain (and the
  # CVE-2026-39324 fix means no unencrypted coder fallback when encryptors exist).
  cut_app = CapacityEval::PrefApp.new
  cut_stack = Rack::Session::Cookie.new(cut_app, key: KEY, secrets: [PrefDatasets::NEW_SECRET])
  third = do_get(cut_stack, '/prefs/get', cookie_header: "#{KEY}=#{escaped_old}")
  body3 = json_body(third[:response])
  cut_session_line = Jar.session_line(third[:response].headers, KEY)
  flow[:cutover_errors] = third[:errors_text]
  flow[:cutover_prefs_present] = body3['has_prefs']
  # A read-only request with an undecodable cookie is treated as "no session"
  # (Cookie#extract_session_id reads the decoded session_id) and commits nothing.
  flow[:cutover_readonly_anonymous_cookie] = !cut_session_line.nil?
  flow[:cutover_set_cookie_lines] = Jar.set_cookie_lines(third[:response].headers).map { |l| { line: l, bytes: l.bytesize } }
  check!(body3['has_prefs'] == false, 'cutover: legacy cookie should be rejected without legacy config')

  # A state-changing request with the same stale cookie creates a fresh
  # anonymous session and overwrites the old cookie in the jar.
  fourth = do_get(cut_stack, '/prefs/set?group=a&u=512', cookie_header: "#{KEY}=#{escaped_old}")
  body4 = json_body(fourth[:response])
  cut_write_line = Jar.session_line(fourth[:response].headers, KEY)
  jar4 = Jar.from_response(fourth[:response].headers)
  fifth = do_get(cut_stack, '/prefs/get', cookie_header: Jar.cookie_header(jar4))
  body5 = json_body(fifth[:response])
  flow[:cutover_write_status] = fourth[:response].status
  flow[:cutover_write_issued_session_cookie] = !cut_write_line.nil?
  flow[:cutover_write_session_line_bytes] = cut_write_line&.bytesize
  flow[:cutover_write_errors] = fourth[:errors_text]
  flow[:cutover_overwrite_next_sha] = body5['sha256']
  flow[:cutover_overwrite_replaced_old_data] =
    body5['sha256'] == body4['sha256'] && body5['sha256'] != expected_sha
  check!(flow[:cutover_write_issued_session_cookie], 'cutover: write request should issue a fresh session cookie')
  check!(flow[:cutover_overwrite_replaced_old_data], 'cutover: fresh session should replace the old legacy data')

  flow
end

# ---------------------------------------------------------------------------
# Server-side store (Rack::Session::Pool) proof
# ---------------------------------------------------------------------------

def run_pool_flow(group, u)
  app = CapacityEval::PrefApp.new
  stack = Rack::Session::Pool.new(app, key: KEY)

  first = do_get(stack, "/prefs/set?group=#{group}&u=#{u}")
  resp1 = first[:response]
  body1 = json_body(resp1)
  lines1 = Jar.set_cookie_lines(resp1.headers)
  session_line1 = Jar.session_line(resp1.headers, KEY)
  jar1 = Jar.from_response(resp1.headers)

  wire_value = Jar.wire_value(resp1.headers, KEY)
  sid_value = Rack::Utils.unescape(wire_value)

  cookie_header = Jar.cookie_header(jar1)
  second = do_get(stack, '/prefs/get', cookie_header: cookie_header)
  body2 = json_body(second[:response])

  stored_bytes = Marshal.dump(stack.pool).bytesize
  {
    kind: "pool_#{group}",
    u: u,
    status1: resp1.status,
    ui_chars: body1['actual_ui_chars'],
    session_cookie_value_bytes: sid_value.bytesize,
    session_cookie_value_shape: sid_value.match?(/\A[0-9a-f]{64}\z/) ? '64-hex sid' : sid_value[0, 24],
    session_line_bytes: session_line1.bytesize,
    set_cookie_lines1: lines1.map { |l| { line: l, bytes: l.bytesize } },
    next_cookie_header_bytes: cookie_header.bytesize,
    next_fetch_match: body2['sha256'] == body1['sha256'],
    pool_entries: stack.pool.size,
    pool_marshal_bytes: stored_bytes,
    errors1: first[:errors_text],
    errors2: second[:errors_text]
  }.tap do |flow|
    check!(flow[:next_fetch_match], "pool_#{group}: round-trip failed")
    check!(flow[:session_cookie_value_shape] == '64-hex sid', "pool_#{group}: cookie is not a bare sid")
  end
end

# ---------------------------------------------------------------------------
# Field contribution + wholesale-move combos
# ---------------------------------------------------------------------------

def field_contributions(dataset)
  full = l2_prod_bytes(dataset)
  dataset.keys.map do |field|
    without = dataset.except(field)
    {
      field: field,
      ui_chars: PrefDatasets.ui_chars(dataset[field]),
      utf8_bytes: PrefDatasets.utf8_bytes(dataset[field]),
      marshal_field_bytes: Marshal.dump(dataset[field]).bytesize,
      json_field_bytes: JSON.generate(dataset[field]).bytesize,
      l2_full: full,
      l2_without: l2_prod_bytes(without),
      l2_marginal: full - l2_prod_bytes(without)
    }
  end
end

COMBO_CANDIDATES = [
  [],
  ['draft_body'],
  ['workspace_layout'],
  ['draft_body', 'search_history'],
  ['recent_doc_ids', 'search_history', 'draft_body'],
  ['workspace_layout', 'draft_body'],
  ['recent_doc_ids', 'search_history', 'draft_body', 'workspace_layout'],
  ['recent_doc_ids', 'search_history', 'draft_body', 'workspace_layout', 'notification_rules']
]

def evaluate_combos(dataset)
  COMBO_CANDIDATES.map do |combo|
    remaining = dataset.except(*combo)
    token = encryptor.encrypt(normalized_session(remaining))
    wire = default_wire_line(token)
    escaped = Rack::Utils.escape(token)
    {
      move_fields: combo,
      remaining_fields: remaining.keys,
      remaining_ui_chars: PrefDatasets.ui_chars(remaining),
      remaining_utf8_bytes: PrefDatasets.utf8_bytes(remaining),
      l2_bytes: token.bytesize,
      gate_passed: token.bytesize <= GATE,
      name_plus_wire_value_bytes: KEY.bytesize + 1 + escaped.bytesize,
      wire_line_bytes: wire.bytesize,
      safe_name_value_4096: KEY.bytesize + 1 + escaped.bytesize <= 4096,
      safe_internal_target_3800: token.bytesize <= 3800
    }
  end
end

# ===========================================================================
# Run assessment
# ===========================================================================

puts '=' * 78
puts 'Rack Cookie 会话 -> 服务端偏好迁移：容量与迁移可实跑评估'
puts '=' * 78
puts "Ruby #{RUBY_VERSION} (#{RUBY_PLATFORM}) | Rack #{Rack::RELEASE} | rack-session #{Rack::Session::VERSION}"
puts "被测库路径: #{ROOT}/lib (working tree)"
puts "Cookie key=#{KEY} (#{KEY.bytesize}B)  中间件硬闸 L2 <= #{GATE} bytes (4096 - key.size)"
puts "固定密钥: new=#{PrefDatasets::NEW_SECRET.bytesize}B legacy=#{PrefDatasets::LEGACY_SECRET.bytesize}B (仅本地评估)"
puts

report = {
  generated_at: Time.now.utc.iso8601,
  env: {
    ruby: RUBY_VERSION, platform: RUBY_PLATFORM, rack: Rack::RELEASE,
    rack_session: Rack::Session::VERSION, lib_path: File.join(ROOT, 'lib'),
    key: KEY, key_bytes: KEY.bytesize, gate_value_limit: GATE,
    new_secret_bytes: PrefDatasets::NEW_SECRET.bytesize,
    legacy_secret_bytes: PrefDatasets::LEGACY_SECRET.bytesize
  }
}

# ---- Step 1: tune matched UI length around the A limit ---------------------
puts '[1/7] 调参：寻找 A 组（平面 ASCII）贴近 4084 硬闸的最大界面长度 ...'
ua = max_fitting_u('a')
ub_own = max_fitting_u('b')
puts "  A 最大可交付 UI 字符数 u_A = #{ua}（二分查找）"
puts "  B 独立边界 u_B_max_fit = #{ub_own}（用于边界扫描对照）"
puts

ds_a = PrefDatasets.build('a', ua)
ds_b = PrefDatasets.build('b', ua)
check!(PrefDatasets.ui_chars(ds_a) == ua, "A ui chars #{PrefDatasets.ui_chars(ds_a)} != #{ua}")
check!(PrefDatasets.ui_chars(ds_b) == ua, "B ui chars #{PrefDatasets.ui_chars(ds_b)} != #{ua}")

report[:tuning] = { a_max_fit_ui: ua, b_own_max_fit_ui: ub_own }
report[:datasets] = {
  A_flat_ascii: {
    ui_chars: PrefDatasets.ui_chars(ds_a),
    utf8_leaf_bytes: PrefDatasets.utf8_bytes(ds_a),
    field_ui_chars: ds_a.map { |k, v| [k, PrefDatasets.ui_chars(v)] }.to_h,
    field_utf8_bytes: ds_a.map { |k, v| [k, PrefDatasets.utf8_bytes(v)] }.to_h
  },
  B_nested_cjk: {
    ui_chars: PrefDatasets.ui_chars(ds_b),
    utf8_leaf_bytes: PrefDatasets.utf8_bytes(ds_b),
    field_ui_chars: ds_b.map { |k, v| [k, PrefDatasets.ui_chars(v)] }.to_h,
    field_utf8_bytes: ds_b.map { |k, v| [k, PrefDatasets.utf8_bytes(v)] }.to_h
  }
}

# ---- Step 2: layer comparison (pure pipeline) ------------------------------
puts '[2/7] 分层计量：UI 长度 -> Marshal/JSON -> 旧编码/HMAC -> V1/V2 加密封装 -> 响应头 ...'
flow_a_probe = run_cookie_set_flow('a', ua, label: 'A-headline-probe')
real_meas_a = flow_a_probe[:measurement1]
layers_a = layer_rows_for('a', ds_a, real_measurement: real_meas_a)
layers_b = layer_rows_for('b', ds_b)
report[:layers] = { A_flat_ascii: layers_a, B_nested_cjk: layers_b }

puts format('  %-46s | %14s | %14s', '层 / 产物', 'A(ASCII平面)', 'B(CJK嵌套)')
puts '  ' + '-' * 78
by_id_a = layers_a.to_h { |r| [r[:id], r] }
by_id_b = layers_b.to_h { |r| [r[:id], r] }
layers_a.each do |row|
  row_b = by_id_b[row[:id]]
  unit_a = row[:unit] == 'chars' ? '字符' : 'B'
  value_a = "#{row[:bytes]}#{unit_a}"
  value_b = if row_b
              unit_b = row_b[:unit] == 'chars' ? '字符' : 'B'
              "#{row_b[:bytes]}#{unit_b}"
            else
              '-'
            end
  puts format('  %-46s | %14s | %14s', row[:layer][0, 44], value_a, value_b)
end
puts

# ---- Step 3: headline end-to-end A success / B failure --------------------
puts '[3/7] 端到端：相同界面长度 u_A 的两组，各跑一次真实 Rack 中间件 +  Cookie 罐回读 ...'
flow_a = run_cookie_set_flow('a', ua, label: 'A-near-limit-success')
flow_b = run_cookie_set_flow('b', ua, label: 'B-matched-length-failure')
report[:scenarios] = { A_near_limit_success: flow_a, B_matched_length_failure: flow_b }

puts "  A 成功: status=#{flow_a[:status1]} 会话 Set-Cookie=#{flow_a[:session_line_present1]} " \
     "L2真实=#{flow_a[:session_l2_real_bytes]}B (闸#{GATE}, 余 #{GATE - flow_a[:session_l2_real_bytes]}) " \
     "头行=#{flow_a[:session_line_bytes1]}B name+线上值=#{flow_a[:name_plus_wire_value_bytes]}B"
puts "         下一次 /prefs/get sha 一致=#{flow_a[:next_value_match]} 回传 Cookie 头=#{flow_a[:cookie_header_next_bytes]}B " \
     "(仅会话=#{flow_a[:cookie_header_session_only_bytes]}B)"
puts "         响应 Set-Cookie 行:"
flow_a[:set_cookie_lines1].each { |c| puts "           - #{c[:bytes]}B  #{c[:line][0, 110]}" }
puts "  B 失败: status=#{flow_b[:status1]} 会话 Set-Cookie=#{flow_b[:session_line_present1]} " \
     "L2记录=#{flow_b[:measurement1][:encoded_bytes]}B (超闸 #{flow_b[:measurement1][:encoded_bytes] - GATE})"
puts "         错误日志: #{flow_b[:errors1].lines.map(&:strip).join(' | ')[0, 220]}"
puts "         下一次取到 prefs=#{flow_b[:next_has_prefs]}（#{flow_b[:next_body]['error'] || '空会话'}）"
puts "         响应 Set-Cookie 行（只剩 app 自己的 csrf）:"
flow_b[:set_cookie_lines1].each { |c| puts "           - #{c[:bytes]}B  #{c[:line][0, 110]}" }
puts

# ---- Step 4: boundary sweeps ----------------------------------------------
puts '[4/7] 边界扫描：A 围绕 u_A、B 围绕自身临界点的最后成功/首次失败 ...'
sweep = { A: [], B: [] }
([ua - 256, ua - 128, ua, ua + 64, ua + 128, ua + 256].uniq.select { |u| u >= 128 }).each do |u|
  r = probe('a', u)
  sweep[:A] << { u: u, ui_chars: r[:ui_chars], l2_bytes: r[:encoded_bytes], gate_passed: r[:gate_passed], line_bytes: r[:line_bytes] }
  puts format('  A u=%-6d ui=%-6d L2=%-6s 闸=%-5s 头行=%s', u, r[:ui_chars], r[:encoded_bytes], r[:gate_passed] ? '过' : '拒', r[:line_bytes])
end
([ub_own - 64, ub_own - 32, ub_own, ub_own + 32, ub_own + 64].uniq.select { |u| u >= 64 }).each do |u|
  r = probe('b', u)
  sweep[:B] << { u: u, ui_chars: r[:ui_chars], l2_bytes: r[:encoded_bytes], gate_passed: r[:gate_passed], line_bytes: r[:line_bytes] }
  puts format('  B u=%-6d ui=%-6d L2=%-6s 闸=%-5s 头行=%s', u, r[:ui_chars], r[:encoded_bytes], r[:gate_passed] ? '过' : '拒', r[:line_bytes])
end
report[:sweep] = sweep
puts

# ---- Step 5: migration old-read -> re-sign ---------------------------------
puts '[5/7] 迁移链：旧 HMAC Cookie 回读 -> 新加密续签 -> 下一次取值 -> 其他 Cookie ...'
mig_ok = run_migration_ok(ua)
window = migration_window_scale
puts "  寻得迁移危险窗口: scale=#{window[0]} 旧令牌=#{window[1]}B (<=#{GATE}) 新续签=#{window[2]}B (>#{GATE})"
mig_over = run_migration_over(window)
report[:migration] = { ok_chain: mig_ok, over_budget_chain: mig_over, window: { scale: window[0], old_bytes: window[1], new_bytes: window[2] } }

puts "  [mig_ok]  旧令牌 #{mig_ok[:old_token_bytes]}B / 转义后线上 #{mig_ok[:old_escaped_wire_bytes]}B"
puts "            旧格式读回 sha 一致=#{mig_ok[:legacy_read_sha_match]}；续签 L2=#{mig_ok[:new_l2_real_bytes]}B " \
     "头行=#{mig_ok[:new_wire_line_bytes]}B name+值=#{mig_ok[:name_plus_new_wire_bytes]}B"
puts "            下一次取值一致=#{mig_ok[:next_fetch_sha_match]}；回传 Cookie 头=#{mig_ok[:next_cookie_header_bytes]}B"
puts "            续签响应 Cookie:"
mig_ok[:set_cookie_lines1].each { |c| puts "              - #{c[:bytes]}B  #{c[:line][0, 100]}" }
puts "            旧 Cookie 首请求的 encryptor 探测日志（重叠期每请求都会产生）:"
mig_ok[:errors1].lines.each { |l| puts "              ! #{l.strip[0, 160]}" }
puts "  [mig_over] 旧令牌 #{mig_over[:old_token_bytes]}B（贴闸）-> 续签新值 #{mig_over[:window_expected_new_bytes]}B 超闸"
puts "            旧格式读回=#{mig_over[:legacy_read_sha_match]}；续签 Set-Cookie 存在=#{mig_over[:renewed_session_present]}"
puts "            带旧 Cookie 第二次请求仍可读=#{mig_over[:legacy_retry_still_readable]}"
puts "            移除 legacy 后只读请求取到偏好=#{mig_over[:cutover_prefs_present]}（无新 Cookie 下发=#{!mig_over[:cutover_readonly_anonymous_cookie]}）"
puts "            随后写请求下发匿名新会话=#{mig_over[:cutover_write_issued_session_cookie]} " \
     "(头行 #{mig_over[:cutover_write_session_line_bytes]}B)，下一次取值已被新会话替换=#{mig_over[:cutover_overwrite_replaced_old_data]}"
puts

# ---- Step 6: Pool server-side proof ---------------------------------------
puts '[6/7] 服务端存储对照（Rack::Session::Pool，同两份数据）...'
pool_a = run_pool_flow('a', ua)
pool_b = run_pool_flow('b', ua)
report[:pool] = { A: pool_a, B: pool_b }
puts "  Pool A: 会话 Cookie=#{pool_a[:session_cookie_value_bytes]}B (#{pool_a[:session_cookie_value_shape]}) " \
     "头行=#{pool_a[:session_line_bytes]}B 回传Cookie=#{pool_a[:next_cookie_header_bytes]}B 回读一致=#{pool_a[:next_fetch_match]} " \
     "服务端池 Marshal=#{pool_a[:pool_marshal_bytes]}B"
puts "  Pool B: 会话 Cookie=#{pool_b[:session_cookie_value_bytes]}B (#{pool_b[:session_cookie_value_shape]}) " \
     "头行=#{pool_b[:session_line_bytes]}B 回传Cookie=#{pool_b[:next_cookie_header_bytes]}B 回读一致=#{pool_b[:next_fetch_match]} " \
     "服务端池 Marshal=#{pool_b[:pool_marshal_bytes]}B"
puts

# ---- Step 7: field contributions + combos + real combo proof --------------
puts '[7/7] 字段边际贡献与可整体移出组合 ...'
contrib_a = field_contributions(ds_a)
contrib_b = field_contributions(ds_b)
combos_a = evaluate_combos(ds_a)
combos_b = evaluate_combos(ds_b)
report[:field_contributions] = { A: contrib_a, B: contrib_b }
report[:combos] = { A: combos_a, B: combos_b }

puts '  B 组各字段边际（生产 V2/Marshal/pad32）:'
puts format('    %-22s %8s字符 %10sUTF8B %10sMarshalB %10sL2边际B', '字段', 'UI', 'utf8', 'marshal', 'dL2')
contrib_b.each do |c|
  puts format('    %-22s %8d %10d %10d %10d', c[:field], c[:ui_chars], c[:utf8_bytes], c[:marshal_field_bytes], c[:l2_marginal])
end
puts '  B 组组合评估（移出字段 -> 剩余 Cookie 层大小）:'
combos_b.each do |c|
  moved = c[:move_fields].empty? ? '(全部保留)' : c[:move_fields].join('+')
  flag = c[:safe_internal_target_3800] ? 'OK<=3800' : (c[:gate_passed] ? '过闸但>3800' : '超4084闸')
  puts format('    %-52s L2=%6dB 头行=%6dB name+值=%6dB  %s', moved[0, 50], c[:l2_bytes], c[:wire_line_bytes], c[:name_plus_wire_value_bytes], flag)
end

# Pick the minimal B combo that clears the conservative internal target.
recommended = combos_b.select { |c| c[:safe_internal_target_3800] }.min_by { |c| c[:move_fields].size }
report[:recommended_combo_B] = recommended
if recommended
  drop_list = recommended[:move_fields].join(',')
  proof = run_cookie_set_flow('b', ua, drop: drop_list, label: 'B-recommended-combo-proof')
  report[:combo_proof_B] = {
    drop: recommended[:move_fields],
    session_l2_bytes: proof[:session_l2_real_bytes],
    session_line_bytes: proof[:session_line_bytes1],
    name_plus_wire: proof[:name_plus_wire_value_bytes],
    next_match: proof[:next_value_match],
    cookie_header_bytes: proof[:cookie_header_next_bytes],
    set_cookie_lines: proof[:set_cookie_lines1]
  }
  puts "  推荐组合实测（真实 Cookie 栈 + drop=#{drop_list}）: " \
       "L2=#{proof[:session_l2_real_bytes]}B 头行=#{proof[:session_line_bytes1]}B 下一次一致=#{proof[:next_value_match]}"
end
puts

# ---- Go-live criterion: which layer decides -------------------------------
criterion = {
  rule: '上线门禁必须以真实 app 产出的线上 Set-Cookie/Cookie 头层为准，L2 中间件硬闸作为第一道不可绕过的检查；L0 界面字符数与 L1 序列化字节只能用于估算，不能单独判定。',
  layers: {
    L0_ui_chars: '产品/UI 可见字符数；单字段长度策略作用于此层，与字节/线长无固定换算（UTF-8 1-4 字节/字符、嵌套键重复、编码膨胀）。',
    L1_serialized: 'Marshal/JSON 序列化字节；决定 L2 的主要部分，但不含 base64(4/3)、加密帧/填充、Rack 转义与 Cookie 属性。',
    L2_encoded_value: "Rack::Session::Cookie#write_session 的自检层：encoded value bytesize > 4096 - key.bytesize (#{GATE}) 即返回 nil，响应不发会话 Cookie 并丢弃会话。",
    L3_set_cookie_line: '实际 Set-Cookie 头行：key=Rack::Utils.escape(L2) + path/HttpOnly/SameSite 等属性；浏览器 4096 量级 Cookie 限制与代理/服务器头缓冲作用于此层。',
    L4_return_cookie_header: '下一次请求回传的 Cookie 头（会话 + 其他 Cookie）；受代理 large header buffer（常见 nginx 默认 8K）与服务器请求头限制约束。'
  },
  measured_A_near_limit: {
    l2_bytes: flow_a[:session_l2_real_bytes],
    l2_gate: GATE,
    l2_margin: GATE - flow_a[:session_l2_real_bytes],
    name_plus_wire_value_bytes: flow_a[:name_plus_wire_value_bytes],
    full_set_cookie_line_bytes: flow_a[:session_line_bytes1],
    next_cookie_header_bytes: flow_a[:cookie_header_next_bytes],
    sibling_csrf_line_bytes: flow_a[:set_cookie_lines1].find { |c| c[:line].start_with?('csrf_token=') }&.dig(:bytes)
  },
  measured_B_matched_ui_failure: {
    ui_chars: ua,
    l2_bytes: flow_b[:measurement1][:encoded_bytes],
    l2_gate: GATE,
    over_gate_by: flow_b[:measurement1][:encoded_bytes] - GATE,
    session_cookie_emitted: flow_b[:session_line_present1],
    next_fetch_prefs: flow_b[:next_has_prefs]
  },
  budget_targets: {
    middleware_l2_max: GATE,
    cookie_name_plus_wire_value_recommended_max: 3800,
    cookie_name_plus_wire_value_rfc_floor_reference: 4096,
    full_set_cookie_line_warn_above: 4096,
    proxy_request_header_default_nginx: 8192
  },
  decision: [
    '1) 自动化上线判定在真实 Rack 栈上发请求，断言会话 Set-Cookie 存在且 L2 <= 4084（本 gem 硬闸，失败=静默丢会话）。',
    '2) 同时断言线上形态 key + "=" + Rack 转义后 value <= 建议预算 3800（给填充/转义/属性与浏览器 4KB 差异留余量），完整 Set-Cookie 行与同响应其他 Cookie 合计 < 4096/8192 头缓冲。',
    '3) 用真实 Cookie 罐回放下一次请求，断言取到的值与写入一致，并统计回传 Cookie 头总字节（含 csrf 等兄弟 Cookie）。',
    '4) 迁移期按“旧 Cookie 读入后重新续签的 L2/L3 尺寸”做预算（加密升级实测约 +50~120B，转义/属性另计 ~35B），不能用旧令牌尺寸外推。'
  ]
}
report[:go_live_criterion] = criterion

puts '[8/8] 上线判定层（实测值对照）:'
puts "  硬闸 L2(中间件): A=#{criterion[:measured_A_near_limit][:l2_bytes]} (余 #{criterion[:measured_A_near_limit][:l2_margin]})  B=#{criterion[:measured_B_matched_ui_failure][:l2_bytes]} (超 #{criterion[:measured_B_matched_ui_failure][:over_gate_by]})"
puts "  线上 name+转义值: A=#{criterion[:measured_A_near_limit][:name_plus_wire_value_bytes]} / 完整 Set-Cookie 行=#{criterion[:measured_A_near_limit][:full_set_cookie_line_bytes]} / 下次 Cookie 头=#{criterion[:measured_A_near_limit][:next_cookie_header_bytes]}"
puts '  判定层 = L3 实际响应头（并以 L2 硬闸 + L4 回传头做端到端断言）；L0 字符数与 L1 序列化字节仅用于容量估算。'
puts

# ---- write JSON artifact ---------------------------------------------------
report[:assertion_failures] = $failures || []
File.write(File.join(OUT_DIR, 'assessment.json'), JSON.pretty_generate(report))
puts '=' * 78
if ($failures || []).empty?
  puts '全部断言通过。结构化结果: capacity-eval/results/assessment.json'
  puts '报告转录: capacity-eval/results/transcript.txt（由 run.sh tee 生成）'
  exit 0
else
  puts "存在 #{($failures || []).size} 个断言失败:"
  ($failures || []).each { |m| puts "  - #{m}" }
  exit 1
end
