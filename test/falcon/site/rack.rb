# frozen_string_literal: true

# Released under the MIT License.
# Copyright, 2026, by Samuel Williams.

require "falcon/site/rack"

require "sus/fixtures/temporary_directory_context"

describe Falcon::Site::Rack do
	include Sus::Fixtures::TemporaryDirectoryContext
	
	let(:path) {File.join(root, "config.ru")}
	
	before do
		File.write(path, "run ->(env) { [200, {}, [\"hello\"]] }\n")
	end
	
	it "loads a Rack application" do
		application = subject.load_application(path)
		
		response = application.call(Protocol::HTTP::Request["GET", "/", {}])
		expect(response.read).to be == "hello"
	end
	
	it "describes the configuration content" do
		content = subject.content_for(path)
		
		expect(content[:path]).to be == File.expand_path(path)
		expect(content[:size]).to be == File.size(path)
		expect(content[:digest]).to be_a(String)
	end
	
	it "unloads dependencies below the configuration directory" do
		FileUtils.mkdir_p(File.join(root, "lib"))
		dependency = File.join(root, "lib", "site_dependency.rb")
		File.write(dependency, "SITE_DEPENDENCY_VERSION = 1\n")
		
		require dependency
		
		expect(subject.unload_dependencies(root)).to be(:include?, dependency)
		expect($LOADED_FEATURES).not.to be(:include?, dependency)
	end
	
	it "detects changed content" do
		first = subject.content_for(path)
		
		File.write(path, "run ->(env) { [200, {}, [\"goodbye\"]] }\n")
		second = subject.content_for(path)
		
		expect(second[:digest]).not.to be == first[:digest]
	end
	
	it "loads a protocol middleware from a .rb file" do
		other = File.join(root, "application.rb")
		File.write(other, <<~'RUBY')
			require "protocol/http/response"
			
			application = Object.new
			
			def application.call(request)
				Protocol::HTTP::Response[200, {}, ["protocol"]]
			end
			
			def application.close
			end
			
			run application
		RUBY
		
		application = subject.load_application(other)
		expect(application.call(Protocol::HTTP::Request["GET", "/", {}]).read).to be == "protocol"
	end
	
	it "rejects unsupported configuration files" do
		other = File.join(root, "config.txt")
		File.write(other, "hello")
		
		expect do
			subject.load_application(other)
		end.to raise_exception(ArgumentError, message: be(:include?, "Unsupported site configuration"))
	end
	
	it "rejects missing configuration files" do
		expect do
			subject.load_application(File.join(root, "missing.ru"))
		end.to raise_exception(ArgumentError, message: be(:include?, "No configuration"))
	end
end
