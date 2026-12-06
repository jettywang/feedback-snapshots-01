# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2022-2023, by Samuel Williams.
# Copyright, 2022, by Jeremy Evans.

require 'time'
require 'securerandom'
require 'digest/sha2'
require 'uri'

require 'rack/constants'
require 'rack/request'
require 'rack/response'
require_relative '../constants'

module Rack

  module Session

    class SessionId
      ID_VERSION = 2

      attr_reader :public_id

      def initialize(public_id)
        @public_id = public_id
      end

      def private_id
        "#{ID_VERSION}::#{hash_sid(public_id)}"
      end

      alias :cookie_value :public_id
      alias :to_s :public_id

      def empty?; false; end
      def inspect; public_id.inspect; end

      private

      def hash_sid(sid)
        Digest::SHA256.hexdigest(sid)
      end
    end

    # Represents a request's temporary request to use a different +SameSite+
    # value. An approval belongs to the middleware and request environment that
    # created it, and to a single redirect target. It is consulted only when
    # that same request commits a session cookie, so a later request cannot
    # reuse it (even if the object itself is carried over).
    class SameSiteApproval
      attr_reader :middleware, :env, :request, :target, :same_site
      attr_reader :status, :reason, :response_status, :response_location

      def initialize(middleware, request, target, same_site)
        @middleware = middleware
        @request = request
        @env = request.env
        @target = target
        @same_site = same_site
        # A pending approval is only meaningful for the response currently being
        # committed. Marking it here lets responders observe it or reject it.
        @status = :pending
      end

      def pending?
        @status == :pending
      end

      def rejected?
        @status == :rejected
      end

      def used?
        @status == :used
      end

      def note_response(status, location)
        @response_status = status
        @response_location = location
      end

      # Mark this approval as not usable for the response that is being
      # committed, with a stable reason for diagnostics.
      def reject!(reason)
        @status = :rejected
        @reason = reason
        self
      end

      # Mark this approval as the one that produced the emitted cookie.
      def use!(reason = :applied)
        @status = :used
        @reason = reason
        self
      end

      def to_h
        {
          same_site: @same_site,
          target: @target,
          status: @status,
          reason: @reason,
          response_status: @response_status,
          response_location: @response_location
        }
      end

      def inspect
        "#<#{self.class.name} #{@status} same_site=#{@same_site.inspect} target=#{@target.inspect}>"
      end
    end

    module Abstract
      # SessionHash is responsible to lazily load the session from store.

      class SessionHash
        include Enumerable
        attr_writer :id

        Unspecified = Object.new

        def self.find(req)
          req.get_header RACK_SESSION
        end

        def self.set(req, session)
          req.set_header RACK_SESSION, session
        end

        def self.set_options(req, options)
          req.set_header RACK_SESSION_OPTIONS, options.dup
        end

        def initialize(store, req)
          @store = store
          @req = req
          @loaded = false
        end

        def id
          return @id if @loaded or instance_variable_defined?(:@id)
          @id = @store.send(:extract_session_id, @req)
        end

        def options
          @req.session_options
        end

        def each(&block)
          load_for_read!
          @data.each(&block)
        end

        def [](key)
          load_for_read!
          @data[key.to_s]
        end

        def dig(key, *keys)
          load_for_read!
          @data.dig(key.to_s, *keys)
        end

        def fetch(key, default = Unspecified, &block)
          load_for_read!
          if default == Unspecified
            @data.fetch(key.to_s, &block)
          else
            @data.fetch(key.to_s, default, &block)
          end
        end

        def has_key?(key)
          load_for_read!
          @data.has_key?(key.to_s)
        end
        alias :key? :has_key?
        alias :include? :has_key?

        # Request that this request's session cookie use +same_site+, provided
        # that the final response is a redirect to +target+. This delegates to
        # the owning middleware; see Persisted#approve_same_site.
        #
        # Returns the approval record so callers can inspect what happened
        # after the response (the middleware exposes it too).
        def approve_same_site(same_site, target:)
          @store.approve_same_site(@req, same_site, target: target)
        end

        # The approvals recorded for this request, across middleware instances.
        def same_site_approvals
          @req ? @store.same_site_approvals(@req) : []
        end

        # The SameSite decisions recorded while this request's session cookie
        # was committed. Each entry reports the approval, its reason and
        # whether a Set-Cookie was actually emitted.
        def same_site_decisions
          @req ? @store.same_site_decisions(@req) : []
        end

        def []=(key, value)
          load_for_write!
          @data[key.to_s] = value
        end
        alias :store :[]=

        def clear
          load_for_write!
          @data.clear
        end

        def destroy
          clear
          @id = @store.send(:delete_session, @req, id, options)
        end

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

        def inspect
          if loaded?
            @data.inspect
          else
            "#<#{self.class}:0x#{self.object_id.to_s(16)} not yet loaded>"
          end
        end

        def exists?
          return @exists if instance_variable_defined?(:@exists)
          @data = {}
          @exists = @store.send(:session_exists?, @req)
        end

        def loaded?
          @loaded
        end

        def empty?
          load_for_read!
          @data.empty?
        end

        def keys
          load_for_read!
          @data.keys
        end

        def values
          load_for_read!
          @data.values
        end

      private

        def load_for_read!
          load! if !loaded? && exists?
        end

        def load_for_write!
          load! unless loaded?
        end

        def load!
          @id, session = @store.send(:load_session, @req)
          @data = stringify_keys(session)
          @loaded = true
        end

        def stringify_keys(other)
          # Use transform_keys after dropping Ruby 2.4 support
          hash = {}
          other.to_hash.each do |key, value|
            hash[key.to_s] = value
          end
          hash
        end
      end

      # ID sets up a basic framework for implementing an id based sessioning
      # service. Cookies sent to the client for maintaining sessions will only
      # contain an id reference. Only #find_session, #write_session and
      # #delete_session are required to be overwritten.
      #
      # All parameters are optional.
      # * :key determines the name of the cookie, by default it is
      #   'rack.session'
      # * :path, :domain, :expire_after, :secure, :httponly, :partitioned and :same_site set
      #   the related cookie options as by Rack::Response#set_cookie
      # * :skip will not a set a cookie in the response nor update the session state
      # * :defer will not set a cookie in the response but still update the session
      #   state if it is used with a backend
      # * :renew (implementation dependent) will prompt the generation of a new
      #   session id, and migration of data to be referenced at the new id. If
      #   :defer is set, it will be overridden and the cookie will be set.
      # * :sidbits sets the number of bits in length that a generated session
      #   id will be.
      #
      # A request can also ask the middleware that actually commits the
      # session to use a temporary +SameSite+ value, tied to this request and
      # to the redirect target the business response finally uses. See
      # Persisted#approve_same_site for details.
      #
      # These options can be set on a per request basis, at the location of
      # <tt>env['rack.session.options']</tt>. Additionally the id of the
      # session can be found within the options hash at the key :id. It is
      # highly not recommended to change its value.
      #
      # Is Rack::Utils::Context compatible.
      #
      # Not included by default; you must require 'rack/session/abstract/id'
      # to use.

      class Persisted
        DEFAULT_OPTIONS = {
          key: RACK_SESSION,
          path: '/',
          domain: nil,
          expire_after: nil,
          secure: false,
          httponly: true,
          partitioned: false,
          defer: false,
          renew: false,
          sidbits: 128,
          cookie_only: true,
          secure_random: ::SecureRandom
        }.freeze

        attr_reader :key, :default_options, :sid_secure, :same_site

        def initialize(app, options = {})
          @app = app
          @default_options = self.class::DEFAULT_OPTIONS.merge(options)
          @key = @default_options.delete(:key)
          @assume_ssl = @default_options.delete(:assume_ssl)
          @cookie_only = @default_options.delete(:cookie_only)
          @same_site = @default_options.delete(:same_site)
          initialize_sid
        end

        def call(env)
          context(env)
        end

        def context(env, app = @app)
          begin
            req = make_request env
            prepare_session(req)
            status, headers, body = app.call(req.env)
            res = Rack::Response::Raw.new status, headers
            commit_session(req, res)
            [status, headers, body]
          ensure
            settle_abandoned_approvals(env)
          end
        end

        private

        def make_request(env)
          Rack::Request.new env
        end

        def initialize_sid
          @sidbits = @default_options[:sidbits]
          @sid_secure = @default_options[:secure_random]
          @sid_length = @sidbits / 4
        end

        # Generate a new session id using Ruby #rand.  The size of the
        # session id is controlled by the :sidbits option.
        # Monkey patch this to use custom methods for session id generation.

        def generate_sid(secure = @sid_secure)
          if secure
            secure.hex(@sid_length)
          else
            "%0#{@sid_length}x" % Kernel.rand(2**@sidbits - 1)
          end
        rescue NotImplementedError
          generate_sid(false)
        end

        # Sets the lazy session at 'rack.session' and places options and session
        # metadata into 'rack.session.options'.

        def prepare_session(req)
          session_was               = req.get_header RACK_SESSION
          session                   = session_class.new(self, req)
          req.set_header RACK_SESSION, session
          req.set_header RACK_SESSION_OPTIONS, @default_options.dup
          session.merge! session_was if session_was
        end

        # Extracts the session id from provided cookies and passes it and the
        # environment to #find_session.

        def load_session(req)
          sid = current_session_id(req)
          sid, session = find_session(req, sid)
          [sid, session || {}]
        end

        # Extract session id from request object.

        def extract_session_id(request)
          sid = request.cookies[@key]
          sid ||= request.params[@key] unless @cookie_only
          sid
        end

        # Returns the current session id from the SessionHash.

        def current_session_id(req)
          req.get_header(RACK_SESSION).id
        end

        # Check if the session exists or not.

        def session_exists?(req)
          value = current_session_id(req)
          value && !value.empty?
        end

        # Session should be committed if it was loaded, any of specific options like :renew, :drop
        # or :expire_after was given and the security permissions match. Skips if skip is given.

        def commit_session?(req, session, options)
          if options[:skip]
            false
          else
            has_session = loaded_session?(session) || forced_session_update?(session, options)
            has_session && security_matches?(req, options)
          end
        end

        def loaded_session?(session)
          !session.is_a?(session_class) || session.loaded?
        end

        def forced_session_update?(session, options)
          force_options?(options) && session && !session.empty?
        end

        def force_options?(options)
          options.values_at(:max_age, :renew, :drop, :defer, :expire_after).any?
        end

        def security_matches?(request, options)
          return true unless options[:secure]
          request.ssl? || @assume_ssl == true
        end

        # Acquires the session from the environment and the session id from
        # the session options and passes them to #write_session. If successful
        # and the :defer option is not true, a cookie will be added to the
        # response with the session's id.

        def commit_session(req, res)
          session = req.get_header RACK_SESSION
          options = session.options

          if options[:drop] || options[:renew]
            session_id = delete_session(req, session.id || generate_sid, options)
            unless session_id
              settle_unused_approvals(req, :dropped)
              record_uncommitted_decision(req, res, :dropped)
              return
            end
          end

          unless commit_session?(req, session, options)
            settle_unused_approvals(req, :not_committed)
            record_uncommitted_decision(req, res, :not_committed)
            return
          end

          session.send(:load!) unless loaded_session?(session)
          session_id ||= session.id
          session_data = session.to_hash.delete_if { |k, v| v.nil? }

          if not data = write_session(req, session_id, session_data, options)
            settle_unused_approvals(req, :write_failed)
            record_uncommitted_decision(req, res, :write_failed)
            req.get_header(RACK_ERRORS).puts("Warning! #{self.class.name} failed to save session. Content dropped.")
          elsif options[:defer] and not options[:renew]
            settle_unused_approvals(req, :deferred)
            record_uncommitted_decision(req, res, :deferred)
            req.get_header(RACK_ERRORS).puts("Deferring cookie for #{session_id}") if $VERBOSE
          else
            cookie = Hash.new
            cookie[:value] = cookie_value(data)
            cookie[:expires] = Time.now + options[:expire_after] if options[:expire_after]
            cookie[:expires] = Time.now + options[:max_age] if options[:max_age]

            default_same_site = if @same_site.respond_to? :call
              @same_site.call(req, res)
            else
              @same_site
            end

            approved_same_site, approval, candidate, decision_reason = resolve_same_site(req, res, default_same_site)

            # A used approval is a per-response decision and takes precedence over
            # the configured default and any same_site in the request options.
            # Otherwise the existing precedence applies: configured default,
            # then per-request options.
            cookie[:same_site] = default_same_site
            cookie.merge!(options)
            cookie[:same_site] = approved_same_site

            previous_cookie = res.get_header('set-cookie')
            set_cookie(req, res, cookie)
            emitted = res.get_header('set-cookie') != previous_cookie

            if approval
              if emitted
                approval.use!(:applied)
              else
                approval.reject!(:not_emitted)
              end
            end

            record_same_site_decision(req, res, candidate, decision_reason, emitted)
          end
        end
        public :commit_session

        def cookie_value(data)
          data
        end

        # Sets the cookie back to the client with session id. We skip the cookie
        # setting if the value didn't change (sid is the same) or expires was given.
        # Returns true when a Set-Cookie header was actually added.

        def set_cookie(request, response, cookie)
          if request.cookies[@key] != cookie[:value] || cookie[:expires]
            response.set_cookie(@key, cookie)
            true
          else
            false
          end
        end

        # Request an approval to use +same_site+ for this request's session
        # cookie, provided that the final response is a redirect to +target+.
        #
        # +target+ may be an absolute URL or a path; a path is resolved against
        # the current request, so the approval is bound to the redirect URL the
        # business response actually uses. The approval is scoped to this
        # middleware instance and to this request environment. Later requests
        # cannot reuse it, even if they hold a reference to the record.
        #
        # If the response's location changes, the response is not a redirect,
        # the session is not committed or the cookie is not emitted (for
        # example because of +defer+), the configured default +same_site+ (or
        # the +same_site+ callable) is used instead. An approval is only used
        # for this middleware's own session cookie; other cookies in the same
        # response keep their own attributes.
        #
        # Returns a SameSiteApproval whose +status+ can be inspected after the
        # response. Each approval is single-use.
        def approve_same_site(request, same_site, target:)
          raise ArgumentError, "same_site must be specified" if same_site.nil?
          raise ArgumentError, "target must be specified" if target.nil?

          target = resolve_approval_target(request, target)

          approvals = request.get_header(RACK_SESSION_SAME_SITE_APPROVALS)
          if approvals.nil?
            approvals = []
            request.set_header(RACK_SESSION_SAME_SITE_APPROVALS, approvals)
          end

          approval = SameSiteApproval.new(self, request, target, same_site)
          approvals << approval
          approval
        end
        public :approve_same_site

        # The approvals recorded for this request, across all middleware
        # instances that took part in it.
        def same_site_approvals(request)
          request.get_header(RACK_SESSION_SAME_SITE_APPROVALS) || []
        end
        public :same_site_approvals

        # Select the SameSite value for this middleware's own cookie. Only an
        # approval created by this middleware for this same request environment
        # is considered, and only when the final response is the approved
        # redirect target. Unused approvals on the request are marked rejected
        # so they cannot silently apply to anything else.
        def resolve_same_site(request, response, cookie_same_site)
          approvals = same_site_approvals(request)
          mine = approvals.select { |approval| approval.middleware.equal?(self) }

          return [cookie_same_site, nil, nil, nil] unless mine.any?

          location = response.get_header('location')

          mine.each { |approval| approval.note_response(response.status, location) }

          candidate = mine.find { |approval| approval.pending? && approval.env.equal?(request.env) }
          candidate ||= mine.first

          usable = mine.find { |approval| approval.pending? && approval.env.equal?(request.env) && same_site_target_matches?(request, approval.target, location, response) }

          unless usable
            reason = if candidate && !candidate.env.equal?(request.env)
              :request_mismatch
            elsif !same_site_redirect?(response)
              :not_redirect
            else
              :target_mismatch
            end

            mine.each { |approval| approval.reject!(reason) if approval.pending? }
            return [cookie_same_site, nil, candidate, reason]
          end

          mine.each { |approval| approval.reject!(:superseded) if approval.pending? && !approval.equal?(usable) }

          [usable.same_site, usable, usable, nil]
        end

        def same_site_redirect?(response)
          [301, 302, 303, 307, 308].include?(response.status)
        end

        def same_site_target_matches?(request, target, location, response)
          return false unless location
          return false unless same_site_redirect?(response)

          resolve_approval_target(request, location) == target
        rescue ArgumentError, URI::Error
          false
        end

        def resolve_approval_target(request, target)
          target = target.to_s
          raise ArgumentError, "target must not be empty" if target.empty?

          uri = URI.parse(target)
          uri = URI.parse(request.base_url).merge(uri) if uri.relative?
          uri.fragment = nil
          uri = uri.normalize

          if (uri.scheme == 'http' && uri.port == 80) || (uri.scheme == 'https' && uri.port == 443)
            uri.port = nil
            uri = uri.normalize
          end

          uri
        end

        # Mark approvals that could not be used because the session cookie was
        # not committed by this response.
        def settle_unused_approvals(request, reason)
          same_site_approvals(request).each do |approval|
            approval.reject!(reason) if approval.middleware.equal?(self) && approval.pending?
          end
        end

        # Record a decision when the session cookie was not emitted at all.
        def record_uncommitted_decision(request, response, reason)
          record_same_site_decision(request, response, nil, reason, false)
        end

        # Record, for this request, which SameSite decision the commit made.
        # This is the observable entry point for responders: it shows whether an
        # approval was actually used or the configured default was kept.
        def record_same_site_decision(request, response, approval, reason, emitted)
          decisions = request.get_header(RACK_SESSION_SAME_SITE_DECISIONS)
          if decisions.nil?
            decisions = []
            request.set_header(RACK_SESSION_SAME_SITE_DECISIONS, decisions)
          end

          decisions << {
            middleware: self,
            approval: approval,
            same_site: approval ? approval.same_site : nil,
            reason: approval ? approval.reason : (reason || :default),
            response_status: response.status,
            response_location: response.get_header('location'),
            emitted: emitted
          }
        end

        # The decisions recorded for this request, across middleware instances.
        def same_site_decisions(request)
          request.get_header(RACK_SESSION_SAME_SITE_DECISIONS) || []
        end
        public :same_site_decisions

        # Ensure approvals left pending by an error or early return do not survive
        # the request as if they were still available.
        def settle_abandoned_approvals(env)
          approvals = env[RACK_SESSION_SAME_SITE_APPROVALS]
          return unless approvals

          approvals.each do |approval|
            approval.reject!(:unused_request) if approval.middleware.equal?(self) && approval.pending?
          end
        end

        # Allow subclasses to prepare_session for different Session classes

        def session_class
          SessionHash
        end

        # All thread safety and session retrieval procedures should occur here.
        # Should return [session_id, session].
        # If nil is provided as the session id, generation of a new valid id
        # should occur within.

        def find_session(env, sid)
          raise '#find_session not implemented.'
        end

        # All thread safety and session storage procedures should occur here.
        # Must return the session id if the session was saved successfully, or
        # false if the session could not be saved.

        def write_session(req, sid, session, options)
          raise '#write_session not implemented.'
        end

        # All thread safety and session destroy procedures should occur here.
        # Should return a new session id or nil if options[:drop]

        def delete_session(req, sid, options)
          raise '#delete_session not implemented'
        end
      end

      class PersistedSecure < Persisted
        class SecureSessionHash < SessionHash
          def [](key)
            if key == "session_id"
              load_for_read!
              case id
              when SessionId
                id.public_id
              else
                id
              end
            else
              super
            end
          end
        end

        def generate_sid(*)
          public_id = super

          SessionId.new(public_id)
        end

        def extract_session_id(*)
          public_id = super
          public_id && SessionId.new(public_id)
        end

        private

        def session_class
          SecureSessionHash
        end

        def cookie_value(data)
          data.cookie_value
        end
      end

      class ID < Persisted
        def self.inherited(klass)
          k = klass.ancestors.find { |kl| kl.respond_to?(:superclass) && kl.superclass == ID }
          unless k.instance_variable_defined?(:"@_rack_warned")
            warn "#{klass} is inheriting from #{ID}.  Inheriting from #{ID} is deprecated, please inherit from #{Persisted} instead" if $VERBOSE
            k.instance_variable_set(:"@_rack_warned", true)
          end
          super
        end

        # All thread safety and session retrieval procedures should occur here.
        # Should return [session_id, session].
        # If nil is provided as the session id, generation of a new valid id
        # should occur within.

        def find_session(req, sid)
          get_session req.env, sid
        end

        # All thread safety and session storage procedures should occur here.
        # Must return the session id if the session was saved successfully, or
        # false if the session could not be saved.

        def write_session(req, sid, session, options)
          set_session req.env, sid, session, options
        end

        # All thread safety and session destroy procedures should occur here.
        # Should return a new session id or nil if options[:drop]

        def delete_session(req, sid, options)
          destroy_session req.env, sid, options
        end
      end
    end
  end
end
