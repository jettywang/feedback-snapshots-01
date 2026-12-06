# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2022-2023, by Samuel Williams.
# Copyright, 2022, by Jeremy Evans.

require 'time'
require 'securerandom'
require 'digest/sha2'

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

    module Abstract
      # SessionHash is responsible to lazily load the session from store.

      class SessionHash
        include Enumerable
        attr_writer :id

        Unspecified = Object.new

        # Fields owned by the server rather than by a client or plugin.  The
        # session identifier is always managed; deployments may add their own
        # privileged fields with the :managed_fields option.
        DEFAULT_MANAGED_FIELDS = ["session_id"].freeze

        def self.find(req)
          req.get_header RACK_SESSION
        end

        def self.set(req, session)
          req.set_header RACK_SESSION, session
        end

        def self.set_options(req, options)
          req.set_header RACK_SESSION_OPTIONS, options.dup
        end

        # Combine the deployment's declared fields with the identifier that is
        # always server-owned.  A store may expose +managed_fields+ directly
        # (the middleware does); otherwise read it from the request options.
        def self.managed_fields_for(store, req)
          fields =
            if store.respond_to?(:managed_fields)
              store.managed_fields
            elsif req.respond_to?(:session_options)
              req.session_options[:managed_fields]
            end

          (Array(fields) | DEFAULT_MANAGED_FIELDS).map(&:to_s).freeze
        end

        def initialize(store, req)
          @store = store
          @req = req
          @loaded = false
          @data = {}
          @managed_data = {}
        end

        # The logical names of fields owned by the server.  Writers that only
        # speak the ordinary Hash API (plugins, client data, middleware) cannot
        # change these; the privileged #managed_write / #managed_update /
        # #managed_delete entry points must be used instead.  The identifiers
        # are compared after stringification so :role and "role" are the same
        # logical field.  The session id is always managed.
        def managed_fields
          self.class.managed_fields_for(@store, @req)
        end

        # Whether +key+ is one of the server-managed logical names, regardless
        # of whether the caller spelled it with a Symbol or a String.
        def managed_field?(key)
          managed_fields.include?(key.to_s)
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
          to_hash.each(&block)
        end

        def [](key)
          load_for_read!
          read_value(key.to_s)
        end

        def dig(key, *keys)
          load_for_read!
          value = read_value(key.to_s)
          return value if keys.empty?
          return nil if value.nil?
          value.dig(*keys)
        end

        def fetch(key, default = Unspecified, &block)
          load_for_read!
          name = key.to_s
          if has_key?(name)
            read_value(name)
          elsif default == Unspecified
            @data.fetch(name, &block)
          else
            @data.fetch(name, default, &block)
          end
        end

        def has_key?(key)
          load_for_read!
          name = key.to_s
          if managed_field?(name)
            @managed_data.key?(name)
          else
            @data.has_key?(name)
          end
        end
        alias :key? :has_key?
        alias :include? :has_key?

        def []=(key, value)
          load_for_write!
          name = key.to_s
          @data[name] = value unless managed_field?(name)
          value
        end
        alias :store :[]=

        # Privileged entry point for server-managed fields.  Ordinary writers
        # cannot reach this path, but the application itself may use it to
        # complete an approved update for one logical key.  +nil+ is a
        # meaningful value and is persisted like any other approved value.
        def managed_write(key, value)
          load_for_write!
          @managed_data[key.to_s] = value
        end

        # Ordinary #clear only drops client-changeable data.  The server-owned
        # fields are removed by #destroy or by the privileged #managed_delete
        # entry point.
        def clear
          load_for_write!
          @data.clear
        end

        def destroy
          load_for_write!
          clear_data
          @id = @store.send(:delete_session, @req, id, options)
        end

        def to_hash
          load_for_read!
          @data.merge(@managed_data)
        end

        def update(hash)
          load_for_write!
          incoming = stringify_keys(hash)
          incoming.delete_if { |key, _| managed_field?(key) }
          @data.update(incoming)
        end
        alias :merge! :update

        # Trusted entry point for a bulk merge.  Unlike #update, managed keys
        # are accepted here; a single call may still update several fields.
        # Ordinary keys follow the normal write path, so an approved bulk merge
        # can update preferences and privileged fields together.
        def managed_update(hash)
          load_for_write!
          stringify_keys(hash).each do |key, value|
            if managed_field?(key)
              @managed_data[key] = value
            else
              @data[key] = value
            end
          end
        end

        def replace(hash)
          load_for_write!
          incoming = stringify_keys(hash)
          incoming.delete_if { |key, _| managed_field?(key) }
          @data.replace(incoming)
        end

        def delete(key)
          load_for_write!
          name = key.to_s
          if name == "session_id"
            # The identifier is derived from the store, not from writable
            # session data.  Removing a loaded copy stays compatible with
            # callers that fashion a plain snapshot from the session, while a
            # later read still resolves the logical identifier.
            @managed_data.delete(name)
            return nil
          end
          return nil if managed_field?(name)
          @data.delete(name)
        end

        # Trusted counterpart of #delete for server-managed fields.
        def managed_delete(key)
          load_for_write!
          @managed_data.delete(key.to_s)
        end

        def inspect
          if loaded?
            to_hash.inspect
          else
            "#<#{self.class}:0x#{self.object_id.to_s(16)} not yet loaded>"
          end
        end

        def exists?
          return @exists if instance_variable_defined?(:@exists)
          @data = {}
          @managed_data = {}
          @exists = @store.send(:session_exists?, @req)
        end

        def loaded?
          @loaded
        end

        def empty?
          load_for_read!
          @data.empty? && @managed_data.empty?
        end

        def keys
          load_for_read!
          @data.keys | @managed_data.keys
        end

        def values
          load_for_read!
          to_hash.values
        end

      private

        def clear_data
          @data.clear
          @managed_data.clear
        end

        def read_value(name)
          if managed_field?(name)
            @managed_data[name]
          else
            @data[name]
          end
        end

        def load_for_read!
          load! if !loaded? && exists?
        end

        def load_for_write!
          load! unless loaded?
        end

        def load!
          @id, session = @store.send(:load_session, @req)
          raw = stringify_keys(session)
          @data = {}
          @managed_data = {}
          raw.each do |key, value|
            if managed_field?(key)
              @managed_data[key] = value
            else
              @data[key] = value
            end
          end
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
      # * :managed_fields declares the logical session keys owned by the
      #   server. Ordinary Hash API writers cannot modify these keys; the
      #   privileged SessionHash#managed_write / #managed_update /
      #   #managed_delete entry points can. Symbol and String spellings of
      #   the same name are treated as one logical key. The session id is
      #   always managed, whatever this option says.
      # * :sidbits sets the number of bits in length that a generated session
      #   id will be.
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

        attr_reader :key, :default_options, :sid_secure, :same_site, :managed_fields

        def initialize(app, options = {})
          @app = app
          @managed_fields = Array(options[:managed_fields] || []).map(&:to_s)
          @default_options = self.class::DEFAULT_OPTIONS.merge(options)
          @default_options.delete(:managed_fields)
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
          req = make_request env
          prepare_session(req)
          status, headers, body = app.call(req.env)
          res = Rack::Response::Raw.new status, headers
          commit_session(req, res)
          [status, headers, body]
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
            return unless session_id
          end

          return unless commit_session?(req, session, options)

          session.send(:load!) unless loaded_session?(session)
          session_id ||= session.id
          session_data = session.to_hash
          # A legacy record may already carry a string "session_id" entry.
          # Commit must leave exactly one authoritative value, and after a
          # renewal that value is the new identifier rather than the old one.
          session_data["session_id"] = session_id if session_data.key?("session_id")
          # +nil+ is a meaningful stored value, both for approved managed
          # fields and ordinary preferences: dropping it at commit would
          # silently turn an explicit empty value into a missing key.

          if not data = write_session(req, session_id, session_data, options)
            req.get_header(RACK_ERRORS).puts("Warning! #{self.class.name} failed to save session. Content dropped.")
          elsif options[:defer] and not options[:renew]
            req.get_header(RACK_ERRORS).puts("Deferring cookie for #{session_id}") if $VERBOSE
          else
            cookie = Hash.new
            cookie[:value] = cookie_value(data)
            cookie[:expires] = Time.now + options[:expire_after] if options[:expire_after]
            cookie[:expires] = Time.now + options[:max_age] if options[:max_age]

            if @same_site.respond_to? :call
              cookie[:same_site] = @same_site.call(req, res)
            else
              cookie[:same_site] = @same_site
            end
            set_cookie(req, res, cookie.merge!(options))
          end
        end
        public :commit_session

        def cookie_value(data)
          data
        end

        # Sets the cookie back to the client with session id. We skip the cookie
        # setting if the value didn't change (sid is the same) or expires was given.

        def set_cookie(request, response, cookie)
          if request.cookies[@key] != cookie[:value] || cookie[:expires]
            response.set_cookie(@key, cookie)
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
            if key.to_s == "session_id"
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
