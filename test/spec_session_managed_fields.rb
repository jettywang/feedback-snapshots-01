# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2022-2023, by Samuel Williams.

require_relative 'helper'
require 'json'
require 'rack/mock'
require 'rack/response'

require_relative '../lib/rack/session/pool'

# End-to-end regression for server-managed session fields.
#
# A legacy session is seeded in the real Pool store with string keys, as older
# plugins used to write them.  The application then interleaves writes through
# the ordinary Hash interface (symbol and string spellings), a bulk merge,
# deletes and the approved entry points.  The regression checks what the
# actual Pool store contains after every commit, what the next request reads,
# and finally what a renewed identifier carries.
#
# It also carries a deliberately naive "assignment-only" policy to show why a
# unit test that exercises a single `session[:role] = ...` cannot cover the
# bulk merge, delete and renewal boundaries.
describe 'Rack::Session::Pool managed fields' do
  # Deterministic public ids, consumed in generation order.
  class ManagedFieldSequence
    def initialize(codes)
      @codes = codes.dup
    end

    def hex(_bits)
      @codes.shift || raise('unexpected session id generation')
    end
  end

  # A policy that only guards the single-assignment operator.  It is a real
  # SessionHash wired into the Pool, but keeps one flat data hash and only
  # filters #[]=; #update, #replace and #delete bypass the managed-field rule.
  # It exists to show what a unit test that exercises a single assignment
  # cannot catch.
  class AssignmentOnlySessionHash < Rack::Session::Abstract::PersistedSecure::SecureSessionHash
    def initialize(store, req)
      super
      @data = {}
      @managed_data = @data
    end

    def exists?
      return @exists if instance_variable_defined?(:@exists)
      @data = {}
      @managed_data = @data
      @exists = @store.send(:session_exists?, @req)
    end

    def load!
      @id, session = @store.send(:load_session, @req)
      @data = stringify_keys(session)
      @managed_data = @data
      @loaded = true
    end

    def [](key)
      load_for_read!
      @data[key.to_s]
    end

    def []=(key, value)
      load_for_write!
      @data[key.to_s] = value unless managed_field?(key.to_s)
    end

    def key?(key)
      load_for_read!
      @data.key?(key.to_s)
    end
    alias :has_key? :key?

    def to_hash
      load_for_read!
      @data.dup
    end

    def update(hash)
      load_for_write!
      @data.update(stringify_keys(hash))
    end
    alias :merge! :update

    def replace(hash)
      load_for_write!
      @data.replace(stringify_keys(hash))
    end

    def delete(key)
      load_for_write!
      @data.delete(key.to_s)
    end

    def clear
      load_for_write!
      @data.clear
    end
  end

  class AssignmentOnlyPool < Rack::Session::Pool
    private

    def session_class
      AssignmentOnlySessionHash
    end
  end

  LEGACY_PUBLIC_ID = 'a' * 32
  RENEWED_PUBLIC_ID = 'b' * 32
  SECOND_PUBLIC_ID = 'c' * 32
  MANAGED_FIELDS = [:role, 'quota', :review_state].freeze

  def private_id(public_id)
    Rack::Session::SessionId.new(public_id).private_id
  end

  def cookie_for(public_id)
    "rack.session=#{public_id}"
  end

  def set_cookie_value(response)
    header = response['Set-Cookie']
    return nil if header.nil?
    header.split(';', 2).first
  end

  def public_id_from_cookie(cookie)
    return nil if cookie.nil?
    cookie.sub(/\Arack\.session=/, '')
  end

  def pool_record(pool, public_id)
    pool.pool[private_id(public_id)]
  end

  def ordered_record(record)
    record.sort_by { |key, _| key.to_s }.to_h
  end

  def role_spellings(record)
    record.keys.select { |key| key.to_s == 'role' }
  end

  # The application itself.  `phase` is a plain String in the Rack env so the
  # script can drive each request without changing the middleware.
  def managed_app
    @managed_app ||= lambda do |env|
      session = env['rack.session']
      phase = env['managed.phase']

      case phase
      when 'restricted'
        # A plugin exercising every ordinary write path, with both spellings.
        session[:role] = 'intruder-symbol'
        session['role'] = 'intruder-string'
        session.store('quota', 999)
        session.update(role: 'intruder-merge', 'theme' => 'dark')
        session.merge!(review_state: 'intruder-merge')
        session['notice'] = nil
      when 'restricted-delete'
        session[:role] = 'intruder-symbol'
        session['role'] = 'intruder-string'
        session.delete(:role)
        session.delete('role')
        session.delete(:quota)
      when 'restricted-replace'
        session.replace('role' => 'intruder-replace', 'theme' => 'dark')
      when 'restricted-clear'
        session.clear
      when 'authorized'
        session[:role] = 'intruder'
        session.managed_update(role: 'editor', 'quota' => nil, :review_state => 'approved')
      when 'delete'
        session[:role] = 'intruder-symbol'
        session['role'] = 'intruder-string'
        session.delete(:role)
        session.delete('role')
        session.managed_delete('review_state')
        session.managed_write('quota', nil)
      when 'renew'
        session[:role] = 'intruder'
        session.managed_update('role' => 'admin', :theme => 'renewed')
        session.options[:renew] = true
      when 'renew-ordinary'
        session[:role] = 'intruder'
        session.options[:renew] = true
      when 'single-assignment-only'
        session[:role] = 'intruder-symbol'
        session['role'] = 'intruder-string'
      when 'read-renewed'
        session[:role] = 'intruder'
      else
        raise "unknown phase #{phase.inspect}"
      end

      view = {
        'phase' => phase,
        'id' => session.id.to_s,
        'session_id_symbol' => session[:session_id],
        'session_id_string' => session['session_id'],
        'role_symbol' => session[:role],
        'role_string' => session['role'],
        'role_present_symbol' => session.key?(:role),
        'role_present_string' => session.key?('role'),
        'theme' => session[:theme],
        'quota_present' => session.key?(:quota),
        'quota' => session['quota'],
        'review_state_present' => session.key?(:review_state),
        'snapshot' => session.to_hash
      }

      Rack::Response.new(JSON.generate(view), 200, 'content-type' => 'application/json').to_a
    end
  end

  def build_pool
    Rack::Session::Pool.new(
      managed_app,
      managed_fields: MANAGED_FIELDS,
      secure_random: ManagedFieldSequence.new([RENEWED_PUBLIC_ID, SECOND_PUBLIC_ID])
    )
  end

  def request(pool, phase, cookie)
    options = { 'managed.phase' => phase }
    options['HTTP_COOKIE'] = cookie if cookie
    response = Rack::MockRequest.new(pool).get('/', options)
    [response, JSON.parse(response.body)]
  end

  it 'normalizes one logical key from legacy string storage through restricted, authorized, delete and renew' do
    pool = build_pool
    legacy_cookie = cookie_for(LEGACY_PUBLIC_ID)

    # Old format: the store holds string keys, written by an earlier plugin.
    pool.pool[private_id(LEGACY_PUBLIC_ID)] = {
      'role' => 'member',
      'theme' => 'legacy',
      'note' => 'seeded-by-old-plugin'
    }

    # 1. Reading sees the same value through either spelling.
    response, view = request(pool, 'restricted', legacy_cookie)
    view['role_symbol'].must_equal 'member'
    view['role_string'].must_equal 'member'
    view['role_present_symbol'].must_equal true
    view['role_present_string'].must_equal true
    view['session_id_symbol'].must_equal LEGACY_PUBLIC_ID
    view['session_id_string'].must_equal LEGACY_PUBLIC_ID

    # Restricted symbol/string assignments, store, update and merge! all
    # leave the managed values in the actual Pool record alone.  The
    # ordinary preference in the same bulk merge still persists through the
    # original interface.
    view['theme'].must_equal 'dark'
    pool.pool.length.must_equal 1
    ordered_record(pool_record(pool, LEGACY_PUBLIC_ID)).must_equal(
      'role' => 'member',
      'theme' => 'dark',
      'note' => 'seeded-by-old-plugin',
      'notice' => nil
    )
    role_spellings(pool_record(pool, LEGACY_PUBLIC_ID)).must_equal ['role']
    # The ordinary store('quota', 999) and the ordinary merge!(role: ...)
    # also failed to create a managed value.
    pool_record(pool, LEGACY_PUBLIC_ID).key?('quota').must_equal false
    pool_record(pool, LEGACY_PUBLIC_ID).key?('review_state').must_equal false
    # An ordinary empty value still persists through the original interface,
    # and a managed nil only appears through the approved entry.
    pool_record(pool, LEGACY_PUBLIC_ID).key?('notice').must_equal true
    pool_record(pool, LEGACY_PUBLIC_ID)['notice'].must_be_nil
    set_cookie_value(response).must_be_nil

    # 2. The approved entry completes a mixed bulk merge: symbol and string
    # keys in one call, including an approved nil value.
    response, view = request(pool, 'authorized', legacy_cookie)
    view['role_symbol'].must_equal 'editor'
    view['role_string'].must_equal 'editor'
    view['quota_present'].must_equal true
    view['quota'].must_be_nil
    view['review_state_present'].must_equal true
    view['snapshot']['review_state'].must_equal 'approved'

    record = ordered_record(pool_record(pool, LEGACY_PUBLIC_ID))
    record.must_equal(
      'role' => 'editor',
      'theme' => 'dark',
      'note' => 'seeded-by-old-plugin',
      'quota' => nil,
      'review_state' => 'approved',
      'notice' => nil
    )
    role_spellings(record).must_equal ['role']
    pool.pool.length.must_equal 1

    # 3. Ordinary deletes cannot remove managed values; the approved delete
    # removes one managed key for good.  An approved nil is written back.
    response, view = request(pool, 'delete', legacy_cookie)
    view['role_symbol'].must_equal 'editor'
    view['role_string'].must_equal 'editor'
    view['quota_present'].must_equal true
    view['quota'].must_be_nil
    view['review_state_present'].must_equal false

    record = ordered_record(pool_record(pool, LEGACY_PUBLIC_ID))
    record.must_equal(
      'role' => 'editor',
      'theme' => 'dark',
      'note' => 'seeded-by-old-plugin',
      'quota' => nil,
      'notice' => nil
    )
    record.key?('review_state').must_equal false
    role_spellings(record).must_equal ['role']

    # 4. Renew migrates the complete logical state to the new identifier.
    response, view = request(pool, 'renew', legacy_cookie)
    renewed_cookie = set_cookie_value(response)
    renewed_cookie.wont_be_nil
    renewed_public_id = public_id_from_cookie(renewed_cookie)
    renewed_public_id.must_equal RENEWED_PUBLIC_ID

    pool.pool.length.must_equal 1
    pool.pool.key?(private_id(LEGACY_PUBLIC_ID)).must_equal false
    record = ordered_record(pool_record(pool, RENEWED_PUBLIC_ID))
    record.must_equal(
      'role' => 'admin',
      'theme' => 'renewed',
      'note' => 'seeded-by-old-plugin',
      'quota' => nil,
      'notice' => nil
    )
    role_spellings(record).must_equal ['role']

    # 5. A new request carrying the renewed identifier sees the full state and
    # cannot change the managed field through an ordinary write.
    response, view = request(pool, 'read-renewed', renewed_cookie)
    view['id'].must_equal RENEWED_PUBLIC_ID
    view['session_id_symbol'].must_equal RENEWED_PUBLIC_ID
    view['session_id_string'].must_equal RENEWED_PUBLIC_ID
    view['role_symbol'].must_equal 'admin'
    view['role_string'].must_equal 'admin'
    view['theme'].must_equal 'renewed'
    view['quota_present'].must_equal true
    view['quota'].must_be_nil
    view['review_state_present'].must_equal false
    view['snapshot'].must_equal(
      'role' => 'admin',
      'theme' => 'renewed',
      'note' => 'seeded-by-old-plugin',
      'quota' => nil,
      'notice' => nil
    )
    set_cookie_value(response).must_be_nil

    # No second record, no second role spelling, and the old identifier stays
    # gone after the read.
    pool.pool.length.must_equal 1
    pool.pool.key?(private_id(RENEWED_PUBLIC_ID)).must_equal true
    pool.pool.key?(private_id(LEGACY_PUBLIC_ID)).must_equal false
    record = pool_record(pool, RENEWED_PUBLIC_ID)
    role_spellings(record).must_equal ['role']
    record['role'].must_equal 'admin'
    record['quota'].must_be_nil
  end

  it 'shows that a single-assignment check cannot cover bulk merge, delete or renew' do
    # Pool A: the single-assignment guard holds, but an ordinary bulk merge
    # escapes and a renewal migrates the escaped value.
    pool = AssignmentOnlyPool.new(
      managed_app,
      managed_fields: MANAGED_FIELDS,
      secure_random: ManagedFieldSequence.new([SECOND_PUBLIC_ID])
    )
    pool.pool[private_id(LEGACY_PUBLIC_ID)] = { 'role' => 'member' }

    # Prove the Pool actually used the naive subclass for a request.
    probe = Rack::MockRequest.env_for(
      '/', 'HTTP_COOKIE' => cookie_for(LEGACY_PUBLIC_ID), 'managed.phase' => 'single-assignment-only'
    )
    pool.call(probe)
    probe['rack.session'].class.must_equal AssignmentOnlySessionHash

    # A unit test that stops here is green: the single-assignment guard
    # rejects both spellings and the stored value survives.
    response, view = request(pool, 'single-assignment-only', cookie_for(LEGACY_PUBLIC_ID))
    view['role_symbol'].must_equal 'member'
    view['role_string'].must_equal 'member'

    # The same naive policy lets an ordinary bulk merge through, so the real
    # store now holds the intruder value even though the single-assignment
    # check above passed.
    response, view = request(pool, 'restricted', cookie_for(LEGACY_PUBLIC_ID))
    pool_record(pool, LEGACY_PUBLIC_ID)['role'].must_equal 'intruder-merge'

    # Renewing through the ordinary interface migrates that escaped value to
    # the new identifier; a single-assignment test never sees this.
    response, view = request(pool, 'renew-ordinary', cookie_for(LEGACY_PUBLIC_ID))
    renewed_cookie = set_cookie_value(response)
    renewed_cookie.wont_be_nil
    record = pool_record(pool, public_id_from_cookie(renewed_cookie))
    record['role'].must_equal 'intruder-merge'

    # Pool B: the naive guard holds for assignment but an ordinary delete
    # still removes the managed value from the real store.
    deleting_pool = AssignmentOnlyPool.new(
      managed_app,
      managed_fields: MANAGED_FIELDS,
      secure_random: ManagedFieldSequence.new([SECOND_PUBLIC_ID])
    )
    deleting_pool.pool[private_id(LEGACY_PUBLIC_ID)] = { 'role' => 'member' }
    response, view = request(deleting_pool, 'single-assignment-only', cookie_for(LEGACY_PUBLIC_ID))
    view['role_symbol'].must_equal 'member'
    response, view = request(deleting_pool, 'restricted-delete', cookie_for(LEGACY_PUBLIC_ID))
    deleting_pool.pool[private_id(LEGACY_PUBLIC_ID)].key?('role').must_equal false

    # Pool D: the naive guard holds for assignment, but an ordinary clear
    # still erases the managed value from the real store.
    clearing_pool = AssignmentOnlyPool.new(
      managed_app,
      managed_fields: MANAGED_FIELDS,
      secure_random: ManagedFieldSequence.new([SECOND_PUBLIC_ID])
    )
    clearing_pool.pool[private_id(LEGACY_PUBLIC_ID)] = { 'role' => 'member', 'theme' => 'legacy' }
    response, view = request(clearing_pool, 'restricted-clear', cookie_for(LEGACY_PUBLIC_ID))
    clearing_pool.pool[private_id(LEGACY_PUBLIC_ID)].must_equal({})

    # Pool C: the naive guard holds for assignment but an ordinary replace
    # still overwrites the managed value in the real store.
    replacing_pool = AssignmentOnlyPool.new(
      managed_app,
      managed_fields: MANAGED_FIELDS,
      secure_random: ManagedFieldSequence.new([SECOND_PUBLIC_ID])
    )
    replacing_pool.pool[private_id(LEGACY_PUBLIC_ID)] = { 'role' => 'member' }
    response, view = request(replacing_pool, 'single-assignment-only', cookie_for(LEGACY_PUBLIC_ID))
    view['role_symbol'].must_equal 'member'
    response, view = request(replacing_pool, 'restricted-replace', cookie_for(LEGACY_PUBLIC_ID))
    replacing_pool.pool[private_id(LEGACY_PUBLIC_ID)].must_equal(
      'role' => 'intruder-replace', 'theme' => 'dark'
    )
  end
end
