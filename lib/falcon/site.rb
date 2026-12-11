# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "json"

require "console"
require "protocol/http/response"
require "protocol/http/body/wrapper"

module Falcon
	# A site is a named application whose configuration can be replaced while it is
	# serving requests.
	#
	# Each successful reload creates a new generation. New requests are dispatched
	# to the current generation, while requests that are still reading an older
	# response body keep that generation alive. The older generation is closed only
	# when its last response body has been closed, so long responses finish
	# naturally instead of being cut off by a configuration change.
	#
	# A site builds its application through a loader. The loader is invoked once
	# when the site is created and again on every reload. If the loader raises, the
	# current generation keeps serving and the failure is recorded in the status.
	#
	# The loader may return an application directly, or a tuple of
	# `[application, content, sources]`. The content is opaque to the site; it is
	# compared between reloads to skip candidates whose content is unchanged.
	class Site
		DEFAULT_STATUS_PATH = "/.falcon/status"
		
		# A single application generation.
		#
		# Generations are reference counted by the requests using them. The count is
		# managed by {Site} under its mutex.
		class Generation
			# Initialize a generation.
			# @parameter id [Integer] The generation number.
			# @parameter application [Object] The application (middleware) for this generation.
			# @parameter content [Object] An opaque description of the generation's content.
			# @parameter sources [Array(String)] The configuration sources used to build it.
			def initialize(id, application, content, sources)
				@id = id
				@application = application
				@content = content
				@sources = Array(sources).freeze
				@references = 0
				@active = true
				@closed = false
				@started_at = Process.clock_gettime(Process::CLOCK_MONOTONIC)
			end
			
			# @attribute [Integer] The generation number.
			attr_reader :id
			
			# @attribute [Object] The application for this generation.
			attr_reader :application
			
			# @attribute [Object] The content description for this generation.
			attr_reader :content
			
			# @attribute [Array(String)] The configuration sources for this generation.
			attr_reader :sources
			
			# @attribute [Integer] The number of in-flight requests using this generation.
			attr_reader :references
			
			# @attribute [Boolean] Whether this generation is the current one.
			attr_reader :active
			
			# @attribute [Boolean] Whether this generation has been closed.
			attr_reader :closed
			
			# @attribute [Float] The monotonic time at which this generation started.
			attr_reader :started_at
			
			# Whether this generation is inactive and has no requests using it.
			# @returns [Boolean]
			def idle?
				!@active && @references.zero? && !@closed
			end
			
			# Retain this generation for an in-flight request.
			def retain
				@references += 1
			end
			
			# Release this generation after a request has finished.
			# @returns [Boolean] Whether the generation is now idle and can be closed.
			def release
				@references -= 1 if @references > 0
				idle?
			end
			
			# Mark this generation as superseded by a newer generation.
			def deactivate
				@active = false
			end
			
			# Close the application once, regardless of how many times it is called.
			def close
				return if @closed
				@closed = true
				
				@application.close if @application.respond_to?(:close)
			rescue => error
				Console.error(self, "Failed to close generation!", generation: @id, exception: error)
			end
			
			# The status of this generation.
			# @returns [String] One of `"active"`, `"draining"` or `"closed"`.
			def state
				if @active
					"active"
				elsif @closed
					"closed"
				else
					"draining"
				end
			end
			
			# Convert the generation to a status hash.
			# @returns [Hash]
			def as_json
				{
					id: @id,
					content: @content,
					state: state,
					in_flight: @references,
					sources: @sources,
					started_at: @started_at,
				}
			end
		end
		
		# Wrap a response body so the generation is released when the body is closed.
		class Body < Protocol::HTTP::Body::Wrapper
			# @parameter body [Protocol::HTTP::Body::Readable] The body to wrap.
			# @parameter generation [Generation] The generation that produced the response.
			# @parameter site [Site] The site that owns the generation.
			def initialize(body, generation, site)
				super(body)
				
				@generation = generation
				@site = site
				@released = false
			end
			
			# Close the underlying body and release the generation.
			# @parameter error [Exception | Nil] The error that caused the close.
			def close(error = nil)
				super
			ensure
				unless @released
					@released = true
					@site.release(@generation)
				end
			end
			
			# @returns [Boolean] The wrapper does not support rewinding.
			def rewindable?
				false
			end
			
			# @returns [Boolean] Rewinding is not supported.
			def rewind
				false
			end
		end
		
		# Initialize a site.
		#
		# @parameter name [String] The logical site name.
		# @parameter loader [Proc] A callable returning a new application. It may return
		#   the application itself, or a tuple of `[application, content, sources]`.
		# @parameter fingerprint [Proc | Nil] A cheap callable returning the content
		#   description of the current configuration, without building the application.
		#   When provided, an unchanged fingerprint skips the loader entirely.
		# @parameter content [Object] An opaque description of the initial content.
		# @parameter sources [Array(String)] The initial configuration sources.
		# @parameter status_path [String | Nil] The path used to expose status, or `nil` to disable it.
		def initialize(name: nil, loader:, fingerprint: nil, authority: nil, content: nil, sources: [], status_path: DEFAULT_STATUS_PATH)
			@name = name
			@loader = loader
			@fingerprint = fingerprint
			@authority = authority
			@status_path = status_path
			
			@mutex = Mutex.new
			@reload_mutex = Mutex.new
			@next_id = 1
			@generations = []
			@closed_generations = []
			@current = nil
			@unavailable = false
			@requests_total = 0
			@reloads = 0
			@skipped_reloads = 0
			@failed_reloads = 0
			@last_error = nil
			@last_reload = nil
			@closed = false
			
			# A site whose initial candidate fails still exists, so that it can be
			# inspected and repaired without preventing its neighbours from starting.
			begin
				application, resolved_content, resolved_sources = normalize(self.build)
			rescue Exception => error
				@unavailable = true
				@failed_reloads += 1
				@last_error = "#{error.class}: #{error.message}"
				
				Console.error(self, "Failed to start site!", site: @name, exception: error)
			else
				generation = Generation.new(@next_id, application, resolved_content || content, resolved_sources || sources)
				@next_id += 1
				@generations << generation
				@current = generation
			end
		end
		
		# @attribute [String | Nil] The logical site name.
		attr_reader :name
		
		# @attribute [String | Nil] The authority which routes to this site.
		attr_reader :authority
		
		# @attribute [String | Nil] The status path.
		attr_reader :status_path
		
		# The current effective generation number.
		# @returns [Integer | Nil]
		def generation
			@mutex.synchronize{@current&.id}
		end
		
		# The current content description.
		# @returns [Object]
		def content
			@mutex.synchronize{@current&.content}
		end
		
		# The number of in-flight responses across all generations.
		# @returns [Integer]
		def in_flight
			@mutex.synchronize do
				@generations.inject(0){|sum, generation| sum + generation.references}
			end
		end
		
		# Call the current generation of the application.
		#
		# The generation is retained until the response body is closed, so status
		# reflects responses that are still being streamed.
		#
		# @parameter request [Protocol::HTTP::Request] The incoming request.
		# @returns [Protocol::HTTP::Response] The response.
		def call(request)
			if status_request?(request)
				return status_response
			end
			
			generation = nil
			
			@mutex.synchronize do
				generation = @current
				
				if generation
					generation.retain
					@requests_total += 1
				end
			end
			
			# A site which has never produced a valid generation (for example after
			# a failed initial configuration) reports the failure instead of
			# affecting the other sites sharing the listener.
			if generation.nil? or @mutex.synchronize{@unavailable}
				return Protocol::HTTP::Response[503, {"content-type" => "text/plain"}, ["Site is not available: #{@last_error}"]]
			end
			
			response = nil
			
			begin
				response = generation.application.call(request)
			rescue
				release(generation)
				raise
			end
			
			annotate(response, generation)
			
			begin
				if body = response&.body and !body.empty?
					response.body = Body.new(body, generation, self)
				else
					release(generation)
				end
			rescue
				release(generation)
				raise
			end
			
			return response
		end
		
		# Replace the current application with a new generation.
		#
		# The candidate is built outside the lock, so a slow or failing candidate
		# never blocks requests to the current generation. If the loader raises, or
		# the candidate does not respond to `call`, the current generation keeps
		# serving and the error is recorded in the status.
		#
		# @parameter content [Object] An opaque description of the new content.
		# @parameter sources [Array(String)] The configuration sources used to build it.
		# @parameter force [Boolean] Whether to activate the candidate even when its content is unchanged.
		# @yields {|site| ...} An optional block returning the new application.
		# @returns [Boolean] Whether the candidate was activated (or was already current).
		def reload(content: nil, sources: nil, force: false)
			return false if @closed
			
			# Reloads of the same site are serialized: two concurrent reloads must not
			# both install a generation from the same starting point. Requests are
			# never blocked by this mutex.
			@reload_mutex.synchronize do
				candidate = nil
				resolved_content = content
				resolved_sources = sources
				
				begin
					# Compute the content description before building the candidate. If
					# it matches the effective generation, the site (and its in-flight
					# responses) is left completely untouched.
					resolved_content ||= self.fingerprint if block_given? == false
					
					if !force and resolved_content and unchanged?(resolved_content)
						@mutex.synchronize do
							@skipped_reloads += 1
							@last_error = nil
							@last_reload = reload_receipt(activated: false, skipped: true)
						end
						
						return true
					end
					
					candidate = block_given? ? yield(self) : self.build
					candidate, resolved_content, resolved_sources = normalize(candidate, resolved_content, resolved_sources)
					
					# The candidate may describe the content that is already effective
					# (for example when the loader had no fingerprint). In that case,
					# discard it rather than replacing the generation.
					if !force and resolved_content and unchanged?(resolved_content)
						close_candidate(candidate)
						
						@mutex.synchronize do
							@skipped_reloads += 1
							@last_error = nil
							@last_reload = reload_receipt(activated: false, skipped: true)
						end
						
						return true
					end
				rescue Exception => error
					@mutex.synchronize do
						@failed_reloads += 1
						@last_error = "#{error.class}: #{error.message}"
						@last_reload = reload_receipt(activated: false, skipped: false, error: @last_error)
					end
					
					Console.error(self, "Failed to reload site!", site: @name, exception: error)
					
					# A failed candidate may have allocated an application that is never
					# used, so close it if the loader produced one before failing.
					close_candidate(candidate)
					
					return false
				end
				
				previous = nil
				
				@mutex.synchronize do
					previous = @current
					
					generation = Generation.new(@next_id, candidate, resolved_content, resolved_sources)
					@next_id += 1
					@generations << generation
					@current = generation
					
					previous&.deactivate
					
					@reloads += 1
					@unavailable = false
					@last_error = nil
					@last_reload = reload_receipt(activated: true, skipped: false, previous: previous)
				end
				
				# Close the previous generation if it had no in-flight requests. If it
				# still has some, the final body close will close it.
				close_generation(previous) if previous
				
				return true
			end
		end
		
		# Release a generation after a request has finished.
		# @parameter generation [Generation] The generation to release.
		def release(generation)
			close = @mutex.synchronize do
				generation.release
			end
			
			close_generation(generation) if close
		end
		
		# Close the site and all its generations.
		def close
			generations = nil
			
			@mutex.synchronize do
				return if @closed
				@closed = true
				@current&.deactivate
				generations = (@generations + @closed_generations).dup
			end
			
			generations.each(&:close)
		end
		
		# The status of this site.
		#
		# The status is computed without blocking on application calls. It exposes
		# the effective generation, the in-flight responses and the content of every
		# generation that has not been closed yet.
		#
		# @returns [Hash]
		def status
			@mutex.synchronize do
				{
					name: @name,
					pid: Process.pid,
					generation: @current&.id,
					effective_generation: @current&.id,
					content: @current&.content,
					in_flight: @generations.inject(0){|sum, generation| sum + generation.references},
					requests_total: @requests_total,
					reloads: @reloads,
					skipped_reloads: @skipped_reloads,
					failed_reloads: @failed_reloads,
					last_error: @last_error,
					last_reload: @last_reload,
					state: @closed ? "closed" : (@current && !@unavailable ? "healthy" : "failed"),
					fibers: fiber_count,
					generations: (@generations + @closed_generations).map(&:as_json),
				}
			end
		end
		
		# Build a status response.
		# @returns [Protocol::HTTP::Response]
		def status_response
			body = JSON.generate(status)
			
			Protocol::HTTP::Response[200, {"content-type" => "application/json"}, [body]]
		end
		
		# Whether the request is a status request for this site.
		#
		# When the site is hosted by {Site::Host}, status is served by the host and
		# this returns `false`.
		#
		# @parameter request [Protocol::HTTP::Request]
		# @returns [Boolean]
		def status_request?(request)
			@status_path and request.path.split("?", 2).first == @status_path
		end
		
		private
		
		# Add generation information to a response so operators can confirm which
		# generation served a request.
		def annotate(response, generation)
			return unless response.respond_to?(:headers)
			
			headers = response.headers
			return unless headers.respond_to?(:add)
			
			headers.add("x-falcon-site", @name.to_s) if @name
			headers.add("x-falcon-generation", generation.id.to_s)
		end
		
		def build
			# The loader may return an application directly, or a tuple of
			# `[application, content, sources]`.
			if @loader.respond_to?(:call)
				@loader.call
			else
				@loader
			end
		end
		
		def fingerprint
			@fingerprint.call if @fingerprint
		end
		
		def unchanged?(content)
			@mutex.synchronize do
				@current and content_key(@current.content) == content_key(content)
			end
		end
		
		# Derive a stable key from a content description.
		#
		# For file descriptions, the digest and size identify the content; the
		# modification time is informational and is ignored so that touching a file
		# without changing it does not replace the generation. Other descriptions
		# are compared directly.
		def content_key(content)
			if content.is_a?(Hash) and content[:digest]
				[content[:path], content[:size], content[:digest], content[:resources], content[:resources_digest]]
			else
				content
			end
		end
		
		def reload_receipt(activated:, skipped:, previous: nil, error: nil)
			{
				at: Process.clock_gettime(Process::CLOCK_MONOTONIC),
				previous_generation: previous&.id,
				effective_generation: @current&.id,
				activated: activated,
				skipped: skipped,
				error: error,
			}
		end
		
		def close_candidate(candidate)
			return unless candidate.respond_to?(:close)
			
			candidate.close
		rescue => error
			Console.error(self, "Failed to close unused candidate!", site: @name, exception: error)
		end
		
		def normalize(result, content = nil, sources = nil)
			if result.is_a?(Array) and result.size == 3 and result[0].respond_to?(:call)
				application, result_content, result_sources = result
				return [application, content || result_content, sources || result_sources]
			end
			
			raise ArgumentError, "The candidate application must respond to `call`!" unless result.respond_to?(:call)
			
			return [result, content, sources]
		end
		
		# The number of closed generations retained for status.
		CLOSED_GENERATIONS = 4
		
		# Close a drained generation.
		#
		# The generation is removed from the live set and closed exactly once.
		# A small number of closed generations are retained so the status document
		# can show what was recently replaced, without growing without bound.
		def close_generation(generation)
			return unless generation
			
			removed = @mutex.synchronize do
				if generation.idle?
					@generations.delete(generation)
					@closed_generations << generation
					@closed_generations.shift while @closed_generations.size > CLOSED_GENERATIONS
					true
				end
			end
			
			generation.close if removed
		end
		
		def fiber_count
			ObjectSpace.each_object(Fiber).count
		rescue
			nil
		end
	end
end
