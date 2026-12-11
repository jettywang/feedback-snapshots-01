# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "async"
require "json"
require "socket"
require "fileutils"

module Falcon
	module AccessLog
		# A tiny line-oriented control server for changing access log destinations
		# without restarting the process.
		#
		# The server listens on a local UNIX socket (or TCP address). Each command
		# is a single JSON object followed by a newline, and the response is a
		# single JSON object followed by a newline. This keeps the control channel
		# completely independent of the request path.
		class Control
			# The default control socket path, relative to the current working directory.
			DEFAULT_PATH = "access-log.control"
			
			# Initialize the control server.
			#
			# @parameter dispatcher [Dispatcher] The dispatcher to control.
			# @parameter path [String] The UNIX socket path to bind to.
			def initialize(dispatcher, path: DEFAULT_PATH)
				@dispatcher = dispatcher
				@path = path
				@server = nil
				@bound_path = nil
			end
			
			# @attribute [String] The requested control socket path.
			attr :path
			
			# @attribute [String] The actual bound control socket path, which may
			# differ from {#path} when another worker is already using it.
			# @returns [String]
			def bound_path
				@bound_path || @path
			end
			
			# Bind the control socket and start accepting connections.
			#
			# The control server runs in a dedicated thread, so it is safe to call
			# this from either an asynchronous or blocking context.
			#
			# @returns [Control] The control server.
			def start
				::FileUtils.mkdir_p(::File.dirname(::File.expand_path(@path)))
				
				@bound_path = self.bind(@path)
				@server = ::UNIXServer.new(@bound_path)
				::File.chmod(0o600, @bound_path)
				
				# The control server runs in its own thread rather than on the
				# request reactor. A control client which connects and then stops
				# reading must not be able to block the server.
				@thread = ::Thread.new do
					Async do
						self.accept
					end
				end
				
				return self
			end
			
			# Close the control server.
			def close
				if @server
					@server.close
					@server = nil
				end
				
				@thread&.join(0.5)
				@thread = nil
				
				::File.unlink(@bound_path) rescue nil if @bound_path
			end
			
			private
			
			# Bind to the given path, avoiding a live socket owned by another
			# worker. Workers in a forked container must not unlink each other's
			# control sockets, so when the path is already accepting connections we
			# fall back to a PID-specific path.
			def bind(path)
				if ::File.exist?(path)
					if self.live?(path)
						return "#{path}.#{::Process.pid}"
					end
					
					# Remove a stale socket file left behind by a previous process:
					::File.unlink(path) rescue nil
				end
				
				return path
			end
			
			def live?(path)
				socket = ::UNIXSocket.new(path)
				socket.close
				return true
			rescue ::Errno::ECONNREFUSED, ::Errno::ENOENT, ::Errno::ENOTSOCK
				return false
			end
			
			def accept
				Async do |task|
					while @server
						begin
							socket = @server.accept
						rescue ::IOError, ::Errno::EBADF
							# The server was closed.
							break
						end
						
						task.async(transient: true) do
							self.handle(socket)
						rescue => error
							# A broken control client must not affect the server.
						ensure
							socket.close rescue nil
						end
					end
				end
			rescue => error
				# The listener was closed from another thread; do not let the
				# shutdown path leak an unhandled task exception.
				::Console.debug(self, "Control server stopped.", exception: error)
			end
			
			def handle(socket)
				line = socket.gets
				return unless line
				
				request = ::JSON.parse(line)
				response = self.dispatch(request)
				
				socket.write(::JSON.generate(response) << "\n")
				socket.flush
			rescue ::JSON::ParserError => error
				socket.write(::JSON.generate({"ok" => false, "error" => error.message}) << "\n")
				socket.flush
			end
			
			def dispatch(request)
				case request["command"]
				when "status"
					{"ok" => true, "status" => @dispatcher.status}
				when "set"
					@dispatcher.destination = request["destination"]
					{"ok" => true, "status" => @dispatcher.status}
				when "clear"
					@dispatcher.destination = nil
					{"ok" => true, "status" => @dispatcher.status}
				when "drain"
					{"ok" => @dispatcher.drain(request["timeout"] || 1.0), "status" => @dispatcher.status}
				when "close"
					{"ok" => true, "status" => @dispatcher.status}
				else
					{"ok" => false, "error" => "Unknown command: #{request["command"].inspect}!"}
				end
			end
		end
	end
end
