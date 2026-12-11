# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "json"

require "async"
require "async/notification"
require "async/barrier"

require_relative "../site"
require_relative "../server"
require_relative "../listener"

module Falcon
	class Site
		# Hosts several sites behind a single listener.
		#
		# The listener is bound once and shared by all sites. Each request is routed
		# to a site by its authority (or by a path prefix), and is then served by
		# the site's current generation. Reloading a site only replaces that site's
		# application; the listener, the process and all other sites are untouched.
		#
		# A `SIGHUP` handler should call {reload!}, which schedules reloads in a
		# dedicated task rather than blocking the signal handler. Reloads run
		# concurrently, so a slow or failing candidate for one site does not delay
		# the others.
		class Host
			# The default status path, shared by all sites.
			DEFAULT_STATUS_PATH = "/.falcon/status"
			
			# A router that dispatches requests by authority and path.
			class Router
				# Initialize the router.
				# @parameter sites [Array(Site)] The sites to route to.
				# @parameter fallback [Object] The application used when no site matches.
				def initialize(sites, fallback = nil)
					@fallback = fallback
					
					@authorities = {}
					@paths = []
					
					sites.each do |site|
						self.add(site)
					end
				end
				
				# @attribute [Hash(String, Site)] The sites indexed by authority.
				attr_reader :authorities
				
				# @attribute [Array(Array(String, Site))] The sites indexed by path prefix, longest first.
				attr_reader :paths
				
				# Add a site to the router.
				#
				# The site's authority is used unless an explicit authority or path is
				# given. A site with neither is reachable by path only, and a single
				# site without either is the default site.
				#
				# @parameter site [Site] The site to add.
				# @parameter authority [String | Nil] The authority to match.
				# @parameter path [String | Nil] The path prefix to match.
				# @returns [Site] The added site.
				def add(site, authority: nil, path: nil)
					authority ||= site.authority if site.respond_to?(:authority)
					
					if authority and !authority.empty?
						@authorities[normalize(authority)] = site
					elsif path
						@paths << [path, site]
						@paths.sort_by!{|prefix, _| -prefix.length}
					else
						@paths << ["/", site]
					end
					
					return site
				end
				
				# Look up the site for a request.
				# @parameter request [Protocol::HTTP::Request]
				# @returns [Site | Nil]
				def lookup(request)
					if authority = request.authority
						if site = @authorities[normalize(authority)]
							return site
						end
					end
					
					path = request.path.split("?", 2).first
					
					@paths.each do |prefix, site|
						return site if path == prefix or path.start_with?(prefix.end_with?("/") ? prefix : "#{prefix}/")
					end
					
					return nil
				end
				
				# Call the site matching the request.
				# @parameter request [Protocol::HTTP::Request]
				# @returns [Protocol::HTTP::Response]
				def call(request)
					# The shared status endpoint reports every site, regardless of
					# which authority the request arrived on.
					if @fallback.respond_to?(:status_request?) and @fallback.status_request?(request)
						return @fallback.call(request)
					end
					
					if site = lookup(request)
						return site.call(request)
					elsif @fallback
						return @fallback.call(request)
					else
						Protocol::HTTP::Response[404, {"content-type" => "text/plain"}, ["Not Found"]]
					end
				end
				
				# Close the router's fallback, but not the sites.
				def close
					@fallback.close if @fallback.respond_to?(:close)
				end
				
				private
				
				def normalize(authority)
					authority.sub(/:\d+$/, "").sub(/\.$/, "").downcase
				end
			end
			
			# The application which serves the shared status endpoint.
			class Status
				# @parameter host [Host] The host to report on.
				# @parameter path [String | Nil] The status path.
				def initialize(host, path)
					@host = host
					@path = path
				end
				
				# Serve the status document.
				# @parameter request [Protocol::HTTP::Request]
				# @returns [Protocol::HTTP::Response]
				def call(request)
					if self.status_request?(request)
						body = JSON.generate(@host.status)
						Protocol::HTTP::Response[200, {"content-type" => "application/json"}, [body]]
					else
						Protocol::HTTP::Response[404, {"content-type" => "text/plain"}, ["Not Found"]]
					end
				end
				
				# Whether the request is for the status document.
				# @parameter request [Protocol::HTTP::Request]
				# @returns [Boolean]
				def status_request?(request)
					@path and request.path.split("?", 2).first == @path
				end
				
				# The fallback has no resources to close.
				def close
				end
			end
			
			# Initialize the host.
			# @parameter sites [Array(Site)] The sites to host.
			# @parameter server_class [Class] The server class to use.
			# @parameter status_path [String | Nil] The shared status path.
			def initialize(sites, server_class: Falcon::Server, status_path: DEFAULT_STATUS_PATH)
				@sites = sites
				@server_class = server_class
				@status_path = status_path
				
				@router = Router.new(sites, Status.new(self, status_path))
				@listener = nil
				@server = nil
				@task = nil
				@endpoint = nil
				@reload_notification = Async::Notification.new
				@closed = false
			end
			
			# @attribute [Array(Site)] The hosted sites.
			attr_reader :sites
			
			# @attribute [Falcon::Listener | Nil] The bound listener.
			attr_reader :listener
			
			# @attribute [Falcon::Server | Nil] The server using the listener.
			attr_reader :server
			
			# Call the router directly. This is useful for testing and for embedding
			# the host behind another server.
			#
			# @parameter request [Protocol::HTTP::Request]
			# @returns [Protocol::HTTP::Response]
			def call(request)
				@router.call(request)
			end
			
			# Bind the listener without running the server.
			# @parameter endpoint [IO::Endpoint::Generic] The endpoint to bind.
			# @returns [Falcon::Listener]
			def bind(endpoint)
				@endpoint = endpoint
				bound = Sync{endpoint.bound}
				
				@listener = make_listener(endpoint, bound)
				
				return @listener
			end
			
			# Run the host using the given bound listener or endpoint.
			#
			# @parameter listener [IO::Endpoint::BoundEndpoint | Falcon::Listener | Nil] The listener to use.
			# @parameter reload [Boolean] Whether to run the reload task.
			# @returns [Async::Task] The task running the server.
			def run(listener = @listener, reload: true)
				binding = listener || @listener
				
				unless binding
					raise ArgumentError, "The host has no listener; call #bind first!"
				end
				
				bound_endpoint = binding.is_a?(Falcon::Listener) ? binding.endpoint : binding
				@endpoint = @endpoint || bound_endpoint
				
				@listener = make_listener(@endpoint, bound_endpoint) unless binding.is_a?(Falcon::Listener)
				
				@server = @server_class.new(@router, bound_endpoint, protocol: protocol, scheme: scheme)
				@task = @server.run
				
				if reload
					@reload_task = Async do
						while true
							@reload_notification.wait
							
							self.reload_sites
						end
					end
				end
				
				return @task
			end
			
			# The protocol used by the server.
			def protocol
				Async::HTTP::Protocol::HTTP1
			end
			
			# The scheme used by the server.
			def scheme
				"http"
			end
			
			# Ask the host to reload every site.
			#
			# The reload runs asynchronously in the host's reload task, so callers
			# (for example a `SIGHUP` handler) never block on a slow candidate.
			def reload!
				@reload_notification.signal
			end
			
			# Reload every site concurrently.
			#
			# Each site builds its candidate in its own task, so a slow candidate for
			# one site does not delay the others. A failed candidate leaves its site
			# serving the previous generation.
			#
			# @returns [Array(Boolean)] Whether each site activated a new generation.
			def reload_sites
				barrier = Async::Barrier.new
				
				results = self.sites.map do |site|
					barrier.async do
						site.reload
					end
				end
				
				barrier.wait
				
				return results.map(&:wait)
			end
			
			# The status of every site.
			# @returns [Hash]
			def status
				{
					pid: Process.pid,
					address: addresses,
					in_flight: @sites.inject(0){|sum, site| sum + site.in_flight},
					fibers: fiber_count,
					sites: @sites.map(&:status),
				}
			end
			
			# The bound addresses, suitable for JSON output.
			# @returns [Array(String)]
			def addresses
				(@listener&.addresses || []).map(&:inspect_sockaddr)
			end
			
			# Stop the server. In-flight responses are given a chance to finish.
			def stop
				@reload_task&.stop
				@task&.stop
				@listener&.close
			rescue => error
				Console.error(self, "Failed to stop sites host!", exception: error)
			end
			
			# Close the host and all its sites.
			def close
				return if @closed
				@closed = true
				
				self.stop
				@sites.each(&:close)
				@router.close
			end
			
			private
			
			def make_listener(endpoint, bound_endpoint)
				Falcon::Listener.new(
					name: "sites",
					scheme: endpoint.scheme,
					protocols: endpoint.protocol.names,
					endpoint: bound_endpoint,
				)
			end
			
			def fiber_count
				ObjectSpace.each_object(Fiber).count
			rescue
				nil
			end
		end
	end
end
