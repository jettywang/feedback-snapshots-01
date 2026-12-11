# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "yaml"

require "samovar"

require_relative "../site"
require_relative "../site/rack"
require_relative "../site/host"
require_relative "../version"

module Falcon
	class Site
		# Implements the `falcon sites` command.
		#
		# The command binds a single listener and hosts every site in the registry
		# behind it. `SIGHUP` reloads every site in place: the process, the listener
		# and the other sites remain untouched, and each site keeps serving its
		# current generation until its candidate is ready.
		class Command < Samovar::Command
			self.description = "Host several Rack sites behind a single listener."
			
			# The command line options.
			options do
				option "--bind <address>", "Bind to the given hostname/address.", default: "http://[::]:8080"
				option "-t/--timeout <duration>", "Specify the maximum time to wait for non-blocking operations.", type: Float, default: nil
				option "--status-path <path>", "Expose status at the given path.", default: Site::DEFAULT_STATUS_PATH
				option "--[no]-status", "Enable or disable the status endpoint.", default: true
			end
			
			# The path to the registry document.
			# @attribute [String]
			many :paths, "Registry documents.", default: ["sites.yml"]
			
			# The registry document path.
			# @returns [String]
			def registry_path
				paths = Array(@paths)
				
				raise ArgumentError, "Please specify a registry document!" if paths.empty?
				
				return File.expand_path(paths.first)
			end
			
			# Parse the registry.
			# @returns [Array(Hash)] The site descriptions.
			def registry
				path = registry_path
				root = File.dirname(path)
				
				document = ::YAML.safe_load(File.read(path), permitted_classes: [], aliases: false)
				
				sites = document.is_a?(Hash) ? document["sites"] : nil
				
				raise ArgumentError, "The registry must have a `sites` list!" unless sites.is_a?(Array)
				
				sites.map do |entry|
					raise ArgumentError, "Each site must have a name!" unless entry["name"]
					raise ArgumentError, "Each site must have a path!" unless entry["path"]
					
					{
						name: entry["name"].to_s,
						path: File.expand_path(entry["path"], entry["root"] || root),
						authority: entry["authority"],
					}
				end
			end
			
			# Build the sites from the registry.
			# @returns [Array(Site)] The sites.
			def sites
				registry.map do |description|
					Site::Rack.build(
						name: description[:name],
						path: description[:path],
						authority: description[:authority],
					)
				end
			end
			
			# Build the host.
			# @returns [Site::Host] The host.
			def host
				Site::Host.new(self.sites, status_path: @options[:status] ? @options[:status_path] : nil)
			end
			
			# The endpoint to bind to.
			# @returns [Async::HTTP::Endpoint]
			def endpoint
				Async::HTTP::Endpoint.parse(@options[:bind], timeout: @options[:timeout])
			end
			
			# Run the host until interrupted.
			def call
				Console.info(self) do |buffer|
					buffer.puts "Falcon Sites v#{VERSION} taking flight!"
					buffer.puts "- Binding to: #{@options[:bind]}"
					buffer.puts "- Registry: #{registry_path}"
					buffer.puts "- To terminate: Ctrl-C or kill #{Process.pid}"
					buffer.puts "- To reload sites: kill -HUP #{Process.pid}"
				end
				
				host = self.host
				
				Sync do
					host.bind(self.endpoint)
					
					previous = Signal.trap(:HUP){host.reload!}
					
					begin
						# The server task belongs to this reactor, so keep the reactor
						# alive until it is stopped.
						task = host.run
						task.wait
					ensure
						Signal.trap(:HUP, previous)
						host.close
					end
				end
			end
		end
	end
end
