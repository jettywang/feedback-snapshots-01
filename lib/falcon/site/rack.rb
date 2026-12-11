# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require_relative "../site"
require_relative "../server"

module Falcon
	class Site
		# Builds {Site} applications from Rack configuration files.
		#
		# A Rack site reads its configuration file on every build, so replacing the
		# file (or the resources it points at) produces a new generation without
		# touching any other site.
		module Rack
			CONFIGURATION_EXTENSIONS = [".ru", ".rb"].freeze
			
			# Load an application from a configuration path.
			#
			# A `.ru` file is parsed as a Rack application and wrapped with
			# {Protocol::Rack::Adapter}. A `.rb` file is evaluated as a protocol
			# middleware, matching {Falcon::Environment::Serve}.
			#
			# Files are parsed from their current contents, so a reload observes the
			# file at the time of the reload rather than a cached `require`.
			#
			# Rack applications commonly load their implementation with
			# `require_relative`, which Ruby caches. Before parsing the configuration,
			# every cached feature under the configuration's directory is removed so
			# that a reload also observes changes to those files. This is what makes a
			# change to a site's own resources take effect on the next reload.
			#
			# @parameter path [String] The configuration path.
			# @returns [Protocol::HTTP::Middleware] The wrapped application.
			def self.load_application(path)
				path = File.expand_path(path)
				
				raise ArgumentError, "No configuration at #{path}!" unless File.file?(path)
				
				extension = File.extname(path)
				
				unless CONFIGURATION_EXTENSIONS.include?(extension)
					raise ArgumentError, "Unsupported site configuration: #{path}!"
				end
				
				unload_dependencies(File.dirname(path))
				
				case extension
				when ".rb"
					application = ::Protocol::HTTP::Middleware.load(path)
					return ::Falcon::Server.protocol_middleware(application, verbose: false, cache: false)
				when ".ru"
					application = ::Protocol::Rack::Adapter.parse_file(path)
					return ::Falcon::Server.rack_middleware(application, verbose: false, cache: false)
				end
			end
			
			# Remove cached features under the given root from `$LOADED_FEATURES`.
			#
			# Only files inside the root are removed, so the rest of the process
			# (gems, the Falcon library, shared preloads) keeps its loaded state.
			#
			# @parameter root [String] The root directory.
			# @returns [Array(String)] The features that were removed.
			def self.unload_dependencies(root)
				root = File.expand_path(root)
				prefix = root.end_with?(File::SEPARATOR) ? root : "#{root}#{File::SEPARATOR}"
				
				removed = []
				
				$LOADED_FEATURES.delete_if do |feature|
					if feature.start_with?(prefix)
						removed << feature
						true
					end
				end
				
				return removed
			end
			
			# File extensions which are considered part of a site's resources.
			RESOURCE_EXTENSIONS = [".rb", ".ru", ".yml", ".yaml", ".erb"].freeze
			
			# Directories which are never considered part of a site's resources.
			IGNORED_DIRECTORIES = [".git", ".venv", "node_modules", "tmp", "log", "vendor"].freeze
			
			# Describe the content of a configuration file.
			#
			# The description includes the resolved path, size, modification time and
			# a digest of the file, plus a digest and count of the local resources
			# (Ruby, Rack and configuration files under the same directory). This means
			# a change to a file the configuration loads also changes the description,
			# even if the configuration file itself is untouched.
			#
			# @parameter path [String] The configuration path.
			# @returns [Hash]
			def self.content_for(path)
				require "digest"
				
				path = File.expand_path(path)
				stat = File.stat(path)
				root = File.dirname(path)
				resources = resources_for(root)
				
				{
					path: path,
					size: stat.size,
					mtime: stat.mtime.to_f,
					digest: Digest::SHA256.file(path).hexdigest,
					resources: resources.size,
					resources_digest: resources_digest(resources),
				}
			end
			
			# Enumerate the resource files under the given root.
			#
			# @parameter root [String] The root directory.
			# @returns [Array(Array(String, Integer, Float))] Path, size and modification time for each resource.
			def self.resources_for(root)
				resources = []
				
				Dir.glob(File.join(root, "**", "*"), File::FNM_DOTMATCH) do |path|
					next unless File.file?(path)
					next unless RESOURCE_EXTENSIONS.include?(File.extname(path))
					
					relative = path.delete_prefix(root).delete_prefix(File::SEPARATOR)
					next if relative.split(File::SEPARATOR).any?{|part| IGNORED_DIRECTORIES.include?(part)}
					
					stat = File.stat(path)
					resources << [relative, stat.size, stat.mtime.to_f]
				end
				
				return resources.sort_by(&:first)
			end
			
			# Compute a digest over the resource manifest.
			# @parameter resources [Array(Array(String, Integer, Float))] The resource manifest.
			# @returns [String] The digest.
			def self.resources_digest(resources)
				require "digest"
				
				Digest::SHA256.hexdigest(resources.map{|path, size, mtime| "#{path}:#{size}:#{mtime}"}.join("\n"))
			end
			
			# Build a site from a configuration path.
			#
			# @parameter name [String] The site name.
			# @parameter path [String] The Rack configuration path.
			# @parameter status_path [String | Nil] The status path, or `nil` to disable it.
			# @returns [Site] The constructed site.
			def self.build(name:, path:, authority: nil, status_path: nil)
				path = File.expand_path(path)
				
				loader = proc do
					# Capture the content at build time, so a file that changes while the
					# candidate is being built is still described by what was actually
					# loaded.
					content = content_for(path)
					
					[load_application(path), content, [path]]
				end
				
				Site.new(
					name: name,
					loader: loader,
					fingerprint: proc{content_for(path)},
					authority: authority,
					content: content_for(path),
					sources: [path],
					status_path: status_path,
				)
			end
		end
	end
end
